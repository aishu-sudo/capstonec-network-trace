from fastapi import FastAPI
from pydantic import BaseModel
from datetime import datetime
import sqlite3
import os
import subprocess
import requests
import json
import sys
from fastapi import FastAPI, BackgroundTasks
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "modules"))
from infra_intel import investigate as run_infra_investigate, normalize_domain
from source_trace import get_local_info, run_traceroute, parse_hops, get_public_ip

from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="NetworkTrace")

DB_PATH = os.path.join(os.path.dirname(__file__), "networktrace.db")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------- investigations ----------------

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
    risk_level: str
    detected_at: str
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
            event.event_id, event.url, event.risk_level, event.detected_at,
            event.device_hostname, event.device_ip, datetime.utcnow().isoformat(),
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


@app.delete("/investigations/{investigation_id}")
def delete_investigation(investigation_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM investigations WHERE id = ?", (investigation_id,))
    conn.execute("DELETE FROM zeek_evidence WHERE investigation_id = ?", (investigation_id,))
    conn.execute("DELETE FROM wazuh_evidence WHERE investigation_id = ?", (investigation_id,))
    conn.execute("DELETE FROM infra_intel WHERE investigation_id = ?", (investigation_id,))
    conn.execute("DELETE FROM url_origin WHERE investigation_id = ?", (investigation_id,))
    conn.commit()
    conn.close()
    return {"status": "deleted", "id": investigation_id}


def find_matching_investigation(domain: str | None):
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


# ---------------- zeek evidence ----------------

class ZeekEvidence(BaseModel):
    log_type: str
    ts: str
    src_ip: str | None = None
    src_port: int | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    proto: str | None = None
    query: str | None = None
    host: str | None = None
    uri: str | None = None


def init_zeek_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS zeek_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER,
            log_type TEXT, ts TEXT, src_ip TEXT, src_port INTEGER,
            dest_ip TEXT, dest_port INTEGER, proto TEXT,
            query TEXT, host TEXT, uri TEXT, received_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_zeek_table()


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
            investigation_id, ev.log_type, ev.ts, ev.src_ip, ev.src_port,
            ev.dest_ip, ev.dest_port, ev.proto, ev.query, ev.host, ev.uri,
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


# ---------------- wazuh evidence ----------------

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
            alert_id TEXT, signature TEXT, severity INTEGER,
            src_ip TEXT, dest_ip TEXT, dest_port INTEGER,
            timestamp TEXT, received_at TEXT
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


# ---------------- source trace (now with public_ip) ----------------

class SourceTrace(BaseModel):
    device_hostname: str
    device_ip: str
    public_ip: str | None = None
    destination: str
    hops: list[dict]
    ts: str


def init_source_trace_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS source_trace (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_hostname TEXT, device_ip TEXT, public_ip TEXT,
            destination TEXT, hops_json TEXT, ts TEXT, received_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_source_trace_table()


@app.post("/source-trace")
def add_source_trace(trace: SourceTrace):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO source_trace (device_hostname, device_ip, public_ip, destination, hops_json, ts, received_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            trace.device_hostname, trace.device_ip, trace.public_ip, trace.destination,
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


# ---------------- infra intel (now with geo) ----------------

class InfraIntel(BaseModel):
    domain: str
    dns: dict
    whois: dict
    ip: str | None = None
    asn: dict
    tls: dict
    geo: dict | None = None


def init_infra_intel_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS infra_intel (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER,
            domain TEXT, dns_json TEXT, whois_json TEXT, ip TEXT,
            asn_json TEXT, tls_json TEXT, geo_json TEXT, received_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_infra_intel_table()


@app.post("/infra-intel")
def add_infra_intel(intel: InfraIntel):
    investigation_id = find_matching_investigation(intel.domain)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO infra_intel (investigation_id, domain, dns_json, whois_json, ip, asn_json, tls_json, geo_json, received_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            investigation_id, intel.domain, json.dumps(intel.dns),
            json.dumps(intel.whois), intel.ip, json.dumps(intel.asn),
            json.dumps(intel.tls), json.dumps(intel.geo or {}),
            datetime.utcnow().isoformat(),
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


# ---------------- url origin (self-reported) ----------------

class UrlOrigin(BaseModel):
    investigation_id: int
    source_app: str
    notes: str | None = None


def init_url_origin_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS url_origin (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER,
            source_app TEXT, notes TEXT, received_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_url_origin_table()


@app.post("/url-origin")
def add_url_origin(origin: UrlOrigin):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO url_origin (investigation_id, source_app, notes, received_at) VALUES (?, ?, ?, ?)",
        (origin.investigation_id, origin.source_app, origin.notes, datetime.utcnow().isoformat()),
    )
    conn.commit()
    conn.close()
    return {"status": "stored"}


@app.get("/url-origin/{investigation_id}")
def get_url_origin(investigation_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT * FROM url_origin WHERE investigation_id = ? ORDER BY id DESC LIMIT 1", (investigation_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


# ---------------- automation: investigate-full ----------------

@app.post("/investigate-full/{investigation_id}")
def investigate_full(investigation_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
    if not row:
        conn.close()
        return {"error": "investigation not found"}
    url = row["url"]
    conn.close()

    domain = normalize_domain(url)
    result = {"domain": domain}

    try:
        infra_data = run_infra_investigate(domain)
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            """
            INSERT INTO infra_intel (investigation_id, domain, dns_json, whois_json, ip, asn_json, tls_json, geo_json, received_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                investigation_id,
                domain,
                json.dumps(infra_data["dns"]),
                json.dumps(infra_data["whois"]),
                infra_data["ip"],
                json.dumps(infra_data["asn"]),
                json.dumps(infra_data["tls"]),
                json.dumps(infra_data.get("geolocation") or infra_data.get("geo") or {}),
                datetime.utcnow().isoformat(),
            ),
        )
        conn.commit()
        conn.close()
        result["infra"] = "stored"
    except Exception as e:
        result["infra_error"] = str(e)

    try:
        hostname, local_ip = get_local_info()
        public_ip = get_public_ip()
        output = run_traceroute(domain)
        hops = parse_hops(output)
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            """
            INSERT INTO source_trace (device_hostname, device_ip, public_ip, destination, hops_json, ts, received_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (hostname, local_ip, public_ip, domain, json.dumps(hops),
             datetime.utcnow().isoformat(), datetime.utcnow().isoformat()),
        )
        conn.commit()
        conn.close()
        result["source_trace"] = f"{len(hops)} hops stored"
    except Exception as e:
        result["source_trace_error"] = str(e)

    return result


# ---------------- automation: investigate-network (ONE copy only) ----------------

@app.post("/investigate-network/{investigation_id}")
def investigate_network(investigation_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
    if not row:
        conn.close()
        return {"error": "investigation not found"}
    url = row["url"]
    conn.close()

    domain = normalize_domain(url)
    project_root = os.path.join(os.path.dirname(__file__), "..")
    pcap_path = os.path.join(project_root, "pcaps", f"auto_{investigation_id}.pcap")
    zeek_logs_dir = os.path.join(project_root, "logs", "zeek")
    suricata_logs_dir = os.path.join(project_root, "logs", "suricata")
    rules_dir = os.path.join(project_root, "integrations", "suricata", "rules")
    result = {"domain": domain}

    try:
        gen_script = f"""
from scapy.all import *
pkts = []
pkts += IP(dst='8.8.8.8')/UDP(dport=53)/DNS(rd=1, qd=DNSQR(qname='{domain}'))
pkts += IP(dst='8.8.8.8')/TCP(dport=80)/Raw(load=b'GET / HTTP/1.1\\r\\nHost: {domain}\\r\\n\\r\\n')
wrpcap(r'{pcap_path}', pkts)
"""
        subprocess.run(["python", "-c", gen_script], check=True, timeout=15)
        result["pcap"] = "generated"
    except Exception as e:
        result["pcap_error"] = str(e)
        return result

    try:
        subprocess.run([
            "docker", "run", "--rm",
            "-v", f"{os.path.join(project_root, 'pcaps')}:/pcaps",
            "-v", f"{zeek_logs_dir}:/logs",
            "-w", "/logs",
            "zeek/zeek", "zeek", "-r", f"/pcaps/auto_{investigation_id}.pcap"
        ], check=True, timeout=60)
        result["zeek"] = "ran"
    except Exception as e:
        result["zeek_error"] = str(e)

    try:
        subprocess.run([
            "docker", "run", "--rm",
            "-v", f"{os.path.join(project_root, 'pcaps')}:/pcaps",
            "-v", f"{rules_dir}:/var/lib/suricata/rules",
            "-v", f"{suricata_logs_dir}:/var/log/suricata",
            "jasonish/suricata", "-r", f"/pcaps/auto_{investigation_id}.pcap",
            "-l", "/var/log/suricata",
            "-S", "/var/lib/suricata/rules/combined.rules"
        ], check=True, timeout=60)
        result["suricata"] = "ran"
    except Exception as e:
        result["suricata_error"] = str(e)

    try:
        from zeek_parser import parse_zeek_log, send_dns_log, send_http_log
        dns_rows = parse_zeek_log(os.path.join(zeek_logs_dir, "dns.log"))
        http_rows = parse_zeek_log(os.path.join(zeek_logs_dir, "http.log"))
        send_dns_log(dns_rows)
        send_http_log(http_rows)
        result["zeek_parsed"] = f"{len(dns_rows)} dns, {len(http_rows)} http"
    except Exception as e:
        result["zeek_parse_error"] = str(e)

    try:
        from wazuh_fetch import fetch_alerts, forward_to_networktrace
        hits = fetch_alerts()
        forward_to_networktrace(hits)
        result["wazuh"] = f"{len(hits)} alerts checked"
    except Exception as e:
        result["wazuh_error"] = str(e)

    # Ingest local Suricata eve.json alerts directly for this investigation
    try:
        eve_path = os.path.join(suricata_logs_dir, "eve.json")
        if os.path.exists(eve_path):
            conn = sqlite3.connect(DB_PATH)
            with open(eve_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    try:
                        ev = json.loads(line)
                    except Exception:
                        continue
                    if ev.get("event_type") == "alert":
                        alert = ev.get("alert", {})
                        alert_uid = f"suri-{investigation_id}-{ev.get('timestamp')}-{alert.get('signature_id')}"
                        exists = conn.execute(
                            "SELECT id FROM wazuh_evidence WHERE alert_id = ?", (alert_uid,)
                        ).fetchone()
                        if not exists:
                            conn.execute(
                                """
                                INSERT INTO wazuh_evidence
                                (investigation_id, alert_id, signature, severity, src_ip, dest_ip, dest_port, timestamp, received_at)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    investigation_id,
                                    alert_uid,
                                    alert.get("signature", "Suricata Alert"),
                                    alert.get("severity"),
                                    ev.get("src_ip"),
                                    ev.get("dest_ip"),
                                    ev.get("dest_port"),
                                    ev.get("timestamp", datetime.utcnow().isoformat()),
                                    datetime.utcnow().isoformat(),
                                ),
                            )
            conn.commit()
            conn.close()
            result["suricata_ingested"] = "ok"
    except Exception as e:
        result["suricata_ingest_error"] = str(e)

    return result


# ---------------- live search & auto-analyze endpoint ----------------

@app.get("/analyze-domain")
def analyze_or_fetch_domain(q: str):
    domain = normalize_domain(q)
    if not domain:
        return {"error": "Invalid domain or URL"}

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT id FROM investigations WHERE url LIKE ? ORDER BY id DESC LIMIT 1",
        (f"%{domain}%",),
    ).fetchone()

    if row:
        inv_id = row["id"]
        has_infra = conn.execute(
            "SELECT id FROM infra_intel WHERE investigation_id = ?", (inv_id,)
        ).fetchone()
        has_zeek = conn.execute(
            "SELECT id FROM zeek_evidence WHERE investigation_id = ?", (inv_id,)
        ).fetchone()
        conn.close()
        if not has_infra:
            investigate_full(inv_id)
        if not has_zeek:
            investigate_network(inv_id)
        return full_report(inv_id)

    conn.close()
    full_url = q if "://" in q else f"http://{q}"
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute(
        """
        INSERT INTO investigations
        (event_id, url, risk_level, detected_at, device_hostname, device_ip, received_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            f"web-{int(datetime.utcnow().timestamp())}",
            full_url,
            "YELLOW",
            datetime.utcnow().isoformat(),
            "web-portal",
            None,
            datetime.utcnow().isoformat(),
        ),
    )
    inv_id = cur.lastrowid
    conn.commit()
    conn.close()

    investigate_full(inv_id)
    investigate_network(inv_id)
    return full_report(inv_id)


# ---------------- full correlated report ----------------

@app.get("/full-report/{investigation_id}")
def full_report(investigation_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    investigation = conn.execute(
        "SELECT * FROM investigations WHERE id = ?", (investigation_id,)
    ).fetchone()
    if not investigation:
        conn.close()
        return {"error": "investigation not found"}
    investigation = dict(investigation)

    url = investigation["url"] or ""
    domain = url.split("/")[2] if "://" in url else url

    zeek_rows = [dict(r) for r in conn.execute(
        "SELECT * FROM zeek_evidence WHERE investigation_id = ?", (investigation_id,)
    ).fetchall()]

    wazuh_rows = [dict(r) for r in conn.execute(
        "SELECT * FROM wazuh_evidence WHERE investigation_id = ?", (investigation_id,)
    ).fetchall()]

    source_row = conn.execute(
        "SELECT * FROM source_trace WHERE destination = ? ORDER BY id DESC LIMIT 1", (domain,)
    ).fetchone()
    source_row = dict(source_row) if source_row else None
    if source_row and source_row.get("hops_json"):
        try:
            source_row["hops"] = json.loads(source_row.pop("hops_json"))
        except Exception:
            pass

    infra_row = conn.execute(
        "SELECT * FROM infra_intel WHERE investigation_id = ? ORDER BY id DESC LIMIT 1",
        (investigation_id,),
    ).fetchone()
    if not infra_row:
        infra_row = conn.execute(
            "SELECT * FROM infra_intel WHERE domain = ? ORDER BY id DESC LIMIT 1", (domain,)
        ).fetchone()
    infra_row = dict(infra_row) if infra_row else None
    if infra_row:
        for key in ("dns_json", "whois_json", "asn_json", "tls_json", "geo_json"):
            if infra_row.get(key):
                try:
                    infra_row[key] = json.loads(infra_row[key])
                except Exception:
                    pass

    origin_row = conn.execute(
        "SELECT * FROM url_origin WHERE investigation_id = ? ORDER BY id DESC LIMIT 1", (investigation_id,)
    ).fetchone()
    origin_row = dict(origin_row) if origin_row else None

    conn.close()

    def classify_phishguard(risk):
        if risk == "RED":
            return "Confirmed"
        if risk == "YELLOW":
            return "Potentially associated"
        return "Unknown"

    def classify_network(zeek, wazuh):
        if wazuh:
            return "Confirmed"
        if zeek:
            return "Strongly associated"
        return "Unknown"

    def classify_infra(infra_row):
        if not infra_row:
            return "Unknown"
        dns = infra_row.get("dns_json", {})
        has_dns = any(dns.get(k) for k in ("A", "AAAA", "CNAME"))
        if has_dns:
            return "Confirmed"
        return "Confirmed absence (no resolvable infrastructure found)"

    return {
        "investigation_id": investigation_id,
        "url": url,
        "domain": domain,
        "device": {
            "hostname": investigation["device_hostname"],
            "ip": investigation["device_ip"],
        },
        "phishguard_verdict": {
            "risk_level": investigation["risk_level"],
            "detected_at": investigation["detected_at"],
            "confidence": classify_phishguard(investigation["risk_level"]),
        },
        "network_evidence": {
            "zeek": zeek_rows,
            "wazuh_suricata": wazuh_rows,
            "confidence": classify_network(zeek_rows, wazuh_rows),
        },
        "source_trace": {
            "latest_trace": source_row,
            "confidence": "Strongly associated" if source_row else "Unknown",
        },
        "infrastructure": {
            "details": infra_row,
            "confidence": classify_infra(infra_row),
        },
        "url_origin": {
            "self_reported": origin_row,
            "note": "User-provided information; not independently verified by network forensics.",
        },
        "attacker_attribution": {
            "status": "Unknown",
            "reason": "Not determinable from network-layer evidence alone. Identifying the sender of a URL requires platform-side data and legal process, which is outside the scope of network forensics.",
        },
    }


# ---------------- dashboard (mount LAST) ----------------

app.mount("/dashboard", StaticFiles(directory="static", html=True), name="dashboard")