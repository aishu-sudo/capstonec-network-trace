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

class WazuhEvidence(BaseModel):
    alert_id: str
    signature: str
    severity: int | None = None
    src_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    timestamp: str


def init_wazuh_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS wazuh_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER,
            alert_id TEXT,
            signature TEXT,
            severity INTEGER,
            src_ip TEXT,
            dest_ip TEXT,
            dest_port INTEGER,
            timestamp TEXT,
            received_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_wazuh_table()


def find_investigation_by_ip(dest_ip: str | None):
    if not dest_ip:
        return None
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    # match via zeek_evidence's dest_ip, since investigations table has no IP directly
    row = conn.execute(
        "SELECT investigation_id FROM zeek_evidence WHERE dest_ip = ? AND investigation_id IS NOT NULL ORDER BY id DESC LIMIT 1",
        (dest_ip,),
    ).fetchone()
    conn.close()
    return row["investigation_id"] if row else None


@app.post("/wazuh-evidence")
def add_wazuh_evidence(ev: WazuhEvidence):
    investigation_id = find_investigation_by_ip(ev.dest_ip)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO wazuh_evidence
        (investigation_id, alert_id, signature, severity, src_ip, dest_ip, dest_port, timestamp, received_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            investigation_id, ev.alert_id, ev.signature, ev.severity,
            ev.src_ip, ev.dest_ip, ev.dest_port, ev.timestamp,
            datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    conn.close()
    return {"status": "stored", "linked_investigation_id": investigation_id}


@app.get("/wazuh-evidence")
def list_wazuh_evidence():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM wazuh_evidence ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

class SourceTrace(BaseModel):
    device_hostname: str
    device_ip: str
    destination: str
    hops: list[dict]
    ts: str


def init_source_trace_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS source_trace (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_hostname TEXT,
            device_ip TEXT,
            destination TEXT,
            hops_json TEXT,
            ts TEXT,
            received_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_source_trace_table()


@app.post("/source-trace")
def add_source_trace(trace: SourceTrace):
    import json
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO source_trace (device_hostname, device_ip, destination, hops_json, ts, received_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            trace.device_hostname, trace.device_ip, trace.destination,
            json.dumps(trace.hops), trace.ts, datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    conn.close()
    return {"status": "stored", "hop_count": len(trace.hops)}


@app.get("/source-trace")
def list_source_trace():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM source_trace ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

class InfraIntel(BaseModel):
    domain: str
    dns: dict
    whois: dict
    ip: str | None = None
    asn: dict
    tls: dict


def init_infra_intel_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS infra_intel (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER,
            domain TEXT,
            dns_json TEXT,
            whois_json TEXT,
            ip TEXT,
            asn_json TEXT,
            tls_json TEXT,
            received_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_infra_intel_table()


@app.post("/infra-intel")
def add_infra_intel(intel: InfraIntel):
    import json
    investigation_id = find_matching_investigation(intel.domain)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO infra_intel (investigation_id, domain, dns_json, whois_json, ip, asn_json, tls_json, received_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            investigation_id, intel.domain, json.dumps(intel.dns),
            json.dumps(intel.whois), intel.ip, json.dumps(intel.asn),
            json.dumps(intel.tls), datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    conn.close()
    return {"status": "stored", "linked_investigation_id": investigation_id}


@app.get("/infra-intel")
def list_infra_intel():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM infra_intel ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]