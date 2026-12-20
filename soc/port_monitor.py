#!/usr/bin/env python3
"""PocketSOC port monitor: scan hosts you own, store results, report changes."""
import datetime
import sqlite3
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

BASE = Path.home() / "PocketSOC"
DB = BASE / "database" / "pocketsoc.db"
LOGS = BASE / "logs"

# Only scan hosts you own. Add your own addresses here.
ALLOWED_TARGETS = {"127.0.0.1", "localhost", "10.27.169.46"}


def init_db(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT NOT NULL,
        scanned_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS open_ports (
        scan_id INTEGER NOT NULL,
        port INTEGER NOT NULL,
        service TEXT,
        FOREIGN KEY (scan_id) REFERENCES scans(id)
    );
    """)


def parse_open_ports(xml_path):
    """Return {port: service_name} for every open port in an nmap XML report."""
    root = ET.parse(xml_path).getroot()
    found = {}
    for port in root.iter("port"):
        state = port.find("state")
        if state is not None and state.get("state") == "open":
            svc = port.find("service")
            name = svc.get("name", "unknown") if svc is not None else "unknown"
            found[int(port.get("portid"))] = name
    return found


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    ports = sys.argv[2] if len(sys.argv) > 2 else "1-10000"

    if target not in ALLOWED_TARGETS:
        sys.exit(f"Refusing to scan {target}: not in ALLOWED_TARGETS.")

    DB.parent.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    xml_file = LOGS / f"scan_{target}_{stamp}.xml"

    subprocess.run(
        ["nmap", "-sT", "-sV", "-p", ports, "-oX", str(xml_file), target],
        check=True, capture_output=True,
    )
    current = parse_open_ports(xml_file)

    conn = sqlite3.connect(DB)
    init_db(conn)
    previous = conn.execute(
        "SELECT id FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1", (target,)
    ).fetchone()

    cur = conn.execute(
        "INSERT INTO scans (target, scanned_at) VALUES (?, ?)", (target, stamp)
    )
    scan_id = cur.lastrowid
    conn.executemany(
        "INSERT INTO open_ports (scan_id, port, service) VALUES (?, ?, ?)",
        [(scan_id, p, s) for p, s in current.items()],
    )
    conn.commit()

    print(f"Target: {target}  Ports scanned: {ports}  Open now: {len(current)}")
    for port, svc in sorted(current.items()):
        print(f"  open  {port}/tcp  {svc}")

    if previous is None:
        print("Baseline saved. Run again later to detect changes.")
    else:
        old = dict(conn.execute(
            "SELECT port, service FROM open_ports WHERE scan_id = ?", (previous[0],)
        ).fetchall())
        new_ports = sorted(set(current) - set(old))
        gone_ports = sorted(set(old) - set(current))
        if not new_ports and not gone_ports:
            print("No changes since last scan.")
        for p in new_ports:
            print(f"ALERT: new open port {p}/tcp ({current[p]})")
        for p in gone_ports:
            print(f"INFO: port {p}/tcp is no longer open")

    conn.close()


if __name__ == "__main__":
    main()
