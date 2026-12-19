#!/usr/bin/env python3
"""Recupere les cours intraday (15 min) et met a jour live.json chiffre en AES-256-GCM."""

from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

PARIS_TZ = ZoneInfo("Europe/Paris")
MOIS_FR = [
    "", "janv.", "févr.", "mars", "avr.", "mai", "juin",
    "juil.", "août", "sept.", "oct.", "nov.", "déc.",
]

NODE_DECRYPT = r"""
const fs = require('fs');
const crypto = require('crypto');
const code = process.env.MON_PEA_SECRET.trim();
const vault = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
const key = crypto.pbkdf2Sync(Buffer.from(code, 'utf8'), Buffer.from(vault.salt, 'base64'), vault.iter, 32, 'sha256');
const ctAll = Buffer.from(vault.ct, 'base64');
const ct = ctAll.subarray(0, ctAll.length - 16);
const tag = ctAll.subarray(ctAll.length - 16);
const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(vault.iv, 'base64'));
decipher.setAuthTag(tag);
const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
process.stdout.write(plain);
"""

NODE_ENCRYPT = r"""
const fs = require('fs');
const crypto = require('crypto');
const code = process.env.MON_PEA_SECRET.trim();
const plain = fs.readFileSync(process.argv[1]);
const outPath = process.argv[2];
const iter = 310000;
const salt = crypto.randomBytes(16);
const iv = crypto.randomBytes(12);
const key = crypto.pbkdf2Sync(Buffer.from(code, 'utf8'), salt, iter, 32, 'sha256');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
const tag = cipher.getAuthTag();
const ct = Buffer.concat([enc, tag]);
fs.writeFileSync(outPath, JSON.stringify({
  v: 1,
  ts: new Date().toISOString(),
  kdf: 'PBKDF2-SHA256',
  iter,
  salt: salt.toString('base64'),
  iv: iv.toString('base64'),
  ct: ct.toString('base64')
}), 'utf8');
"""


def fmt_date_fr(d: dt.date) -> str:
    return f"{d.day} {MOIS_FR[d.month]}"


def fetch_intraday(ticker: str) -> dict | None:
    url = f"https://query1.finance.yahoo.com/v8/finance/chart/{urllib.parse.quote(ticker)}?range=1d&interval=15m"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        res = data.get("chart", {}).get("result")
        return res[0] if res else None
    except Exception:
        return None


def main() -> int:
    secret = (os.environ.get("MON_PEA_SECRET") or "").strip()
    tickers_raw = (os.environ.get("MON_PEA_TICKERS") or "").strip()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    if not secret or not tickers_raw:
        print("Secrets manquants, arret.")
        return 0

    now_paris = dt.datetime.now(PARIS_TZ)
    minutes = now_paris.hour * 60 + now_paris.minute
    in_window = now_paris.weekday() <= 4 and (8 * 60 + 55) <= minutes <= (18 * 60 + 15)
    marche_ouvert = now_paris.weekday() <= 4 and (9 * 60) <= minutes <= (17 * 60 + 40)

    if event_name == "schedule" and not in_window:
        print(f"Hors horaire Euronext ({now_paris.strftime('%H:%M')} Paris), ignore.")
        return 0

    tickers = [t.strip() for t in tickers_raw.split(",") if t.strip()]
    live_path = pathlib.Path("live.json")

    # Charger l'historique quotidien deja accumule dans live.json
    daily_history: list[dict] = []
    if live_path.exists():
        try:
            res = subprocess.run(
                ["node", "-e", NODE_DECRYPT, str(live_path)],
                capture_output=True,
                check=True,
            )
            old_live = json.loads(res.stdout.decode("utf-8"))
            if isinstance(old_live.get("daily_history"), list):
                daily_history = old_live["daily_history"]
        except Exception:
            daily_history = []

    quotes: dict[str, dict] = {}
    intraday: dict[str, dict[str, float]] = {}
    all_times: set[str] = set()
    session_date_str = ""

    for t in tickers:
        chart = fetch_intraday(t)
        if not chart:
            continue
        meta = chart.get("meta") or {}
        price = meta.get("regularMarketPrice")
        prev = meta.get("chartPreviousClose") or meta.get("previousClose")
        ts_list = chart.get("timestamp") or []
        quote_obj = (chart.get("indicators", {}).get("quote") or [{}])[0]
        closes = quote_obj.get("close") or []

        bars: dict[str, float] = {}
        last_bar_dt: dt.datetime | None = None
        for ts, cl in zip(ts_list, closes):
            if cl is None:
                continue
            bar_dt = dt.datetime.fromtimestamp(ts, tz=PARIS_TZ)
            last_bar_dt = bar_dt
            tm_label = bar_dt.strftime("%Hh%M")
            bars[tm_label] = round(float(cl), 4)
            all_times.add(tm_label)

        if last_bar_dt:
            d_str = last_bar_dt.date().isoformat()
            if d_str > session_date_str:
                session_date_str = d_str

        if price is None and bars:
            price = list(bars.values())[-1]
        if price is None:
            continue
        px = float(price)
        pv = float(prev) if (prev is not None and float(prev) > 0) else px
        chg_pct = ((px - pv) / pv) * 100.0 if pv > 0 else 0.0

        quotes[t] = {
            "price": round(px, 4),
            "prev": round(pv, 4),
            "chg_pct": round(chg_pct, 2),
        }
        if bars:
            intraday[t] = bars
        time.sleep(0.12)

    if not quotes:
        print("Aucun cours recupere.")
        return 0

    if not session_date_str:
        session_date_str = now_paris.date().isoformat()
    sess_date_obj = dt.date.fromisoformat(session_date_str)
    session_label = fmt_date_fr(sess_date_obj)

    # Enregistrer / mettre a jour le point quotidien pour l'historique reel
    day_prices = {t: q["price"] for t, q in quotes.items() if t != "^FCHI"}
    day_entry = {"date": session_date_str, "label": session_label, "prices": day_prices}
    daily_history = [row for row in daily_history if row.get("date") != session_date_str]
    daily_history.append(day_entry)
    daily_history.sort(key=lambda r: r.get("date", ""))
    daily_history = daily_history[-365:]

    payload = {
        "updated_at": now_paris.isoformat(timespec="seconds"),
        "heure_paris": now_paris.strftime("%Hh%M"),
        "date_paris": fmt_date_fr(now_paris.date()),
        "session_date": session_date_str,
        "session_label": session_label,
        "marche_ouvert": marche_ouvert,
        "intraday_times": sorted(all_times),
        "quotes": quotes,
        "intraday": intraday,
        "daily_history": daily_history,
    }

    tmp_plain = pathlib.Path("_tmp_live.json")
    tmp_plain.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    try:
        subprocess.run(["node", "-e", NODE_ENCRYPT, str(tmp_plain), str(live_path)], check=True)
    finally:
        if tmp_plain.exists():
            tmp_plain.unlink()

    print(f"live.json chiffre mis a jour ({len(quotes)} valeurs, {now_paris.strftime('%H:%M')} Paris).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
