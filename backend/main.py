from fastapi import FastAPI
from pydantic import BaseModel
from datetime import datetime
import sqlite3
import os

app = FastAPI(title="NetworkTrace")

DB_PATH = os.path.join(os.path.dirname(__file__), "networktrace.db")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT,
            url TEXT,
            risk_level TEXT,
            detected_at TEXT,
            device_hostname TEXT,
            device_ip TEXT,
            received_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_db()


class DetectionEvent(BaseModel):
    event_id: str
    url: str
    risk_level: str          # e.g. RED, YELLOW, GREEN
    detected_at: str         # timestamp from PhishGuard
    device_hostname: str | None = None
    device_ip: str | None = None


@app.get("/")
def root():
    return {"status": "NetworkTrace backend running"}


@app.post("/investigate")
def investigate(event: DetectionEvent):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO investigations
        (event_id, url, risk_level, detected_at, device_hostname, device_ip, received_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event.event_id,
            event.url,
            event.risk_level,
            event.detected_at,
            event.device_hostname,
            event.device_ip,
            datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    conn.close()
    return {"status": "received", "event_id": event.event_id, "url": event.url}


@app.get("/investigations")
def list_investigations():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM investigations ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

class ZeekEvidence(BaseModel):
    log_type: str          # "conn" or "dns" or "http"
    ts: str                # Zeek's own timestamp (epoch string)
    src_ip: str | None = None
    src_port: int | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    proto: str | None = None
    query: str | None = None    # DNS query domain
    host: str | None = None     # HTTP host
    uri: str | None = None      # HTTP uri


def init_zeek_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS zeek_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER,
            log_type TEXT,
            ts TEXT,
            src_ip TEXT,
            src_port INTEGER,
            dest_ip TEXT,
            dest_port INTEGER,
            proto TEXT,
            query TEXT,
            host TEXT,
            uri TEXT,
            received_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_zeek_table()


def find_matching_investigation(domain: str | None):
    """Match Zeek evidence to a PhishGuard investigation by domain substring match."""
    if not domain:
        return None
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT id FROM investigations WHERE url LIKE ? ORDER BY id DESC LIMIT 1",
        (f"%{domain}%",),
    ).fetchone()
    conn.close()
    return row["id"] if row else None


@app.post("/zeek-evidence")
def add_zeek_evidence(ev: ZeekEvidence):
    domain = ev.query or ev.host
    investigation_id = find_matching_investigation(domain)

    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO zeek_evidence
        (investigation_id, log_type, ts, src_ip, src_port, dest_ip, dest_port, proto, query, host, uri, received_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            investigation_id,
            ev.log_type,
            ev.ts,
            ev.src_ip,
            ev.src_port,
            ev.dest_ip,
            ev.dest_port,
            ev.proto,
            ev.query,
            ev.host,
            ev.uri,
            datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    conn.close()
    return {"status": "stored", "linked_investigation_id": investigation_id}


@app.get("/zeek-evidence")
def list_zeek_evidence():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM zeek_evidence ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]