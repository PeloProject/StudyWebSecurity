from __future__ import annotations

import argparse
import sqlite3
import time
from pathlib import Path


DB_PATH = Path(__file__).resolve().parent / "instance" / "security_lab.sqlite3"


def connect() -> sqlite3.Connection:
    if not DB_PATH.exists():
        raise SystemExit("Database not found. Start the web app once with: python app.py")
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def summary() -> None:
    with connect() as db:
        total = db.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]
        suspicious = db.execute("SELECT COUNT(*) AS n FROM audit_log WHERE suspicious = 1").fetchone()["n"]
        print(f"total_requests={total}")
        print(f"suspicious_requests={suspicious}")
        print("")
        rows = db.execute(
            """
            SELECT reasons, COUNT(*) AS n
            FROM audit_log
            WHERE suspicious = 1
            GROUP BY reasons
            ORDER BY n DESC, reasons
            """
        ).fetchall()
        for row in rows:
            print(f"{row['n']:>4}  {row['reasons']}")


def watch(interval: float) -> None:
    last_id = 0
    print("Watching audit_log. Press Ctrl+C to stop.")
    while True:
        with connect() as db:
            rows = db.execute(
                """
                SELECT *
                FROM audit_log
                WHERE id > ?
                ORDER BY id
                """,
                (last_id,),
            ).fetchall()
        for row in rows:
            last_id = row["id"]
            marker = "!" if row["suspicious"] else "-"
            reason = row["reasons"] or "normal"
            print(f"{marker} #{row['id']} {row['method']} {row['path']}?{row['query_string']} {row['status_code']} {reason}")
        time.sleep(interval)


def waf(state: str) -> None:
    value = "1" if state == "on" else "0"
    with connect() as db:
        db.execute(
            "INSERT INTO settings (key, value) VALUES ('waf_enabled', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (value,),
        )
        db.commit()
    print(f"waf_enabled={value}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Defender CLI for the local web security lab.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("summary")
    watch_parser = subparsers.add_parser("watch")
    watch_parser.add_argument("--interval", type=float, default=1.5)
    waf_parser = subparsers.add_parser("waf")
    waf_parser.add_argument("state", choices=["on", "off"])
    args = parser.parse_args()

    if args.command == "summary":
        summary()
    elif args.command == "watch":
        watch(args.interval)
    elif args.command == "waf":
        waf(args.state)


if __name__ == "__main__":
    main()
