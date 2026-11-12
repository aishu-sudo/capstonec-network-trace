import sys
import requests

NETWORKTRACE_URL = "http://127.0.0.1:8010/zeek-evidence"


def parse_zeek_log(filepath):
    """Zeek ASCII logs are tab-separated with #fields header line."""
    rows = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        fields = None
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            values = line.split("\t")
            if fields and len(values) == len(fields):
                rows.append(dict(zip(fields, values)))
    return rows


def clean(val):
    return None if val in ("-", "", None) else val


def send_conn_log(rows):
    for r in rows:
        payload = {
            "log_type": "conn",
            "ts": r.get("ts", ""),
            "src_ip": clean(r.get("id.orig_h")),
            "src_port": int(r["id.orig_p"]) if clean(r.get("id.orig_p")) else None,
            "dest_ip": clean(r.get("id.resp_h")),
            "dest_port": int(r["id.resp_p"]) if clean(r.get("id.resp_p")) else None,
            "proto": clean(r.get("proto")),
        }
        resp = requests.post(NETWORKTRACE_URL, json=payload, timeout=3)
        print(f"[conn] {payload['src_ip']} -> {payload['dest_ip']}:{payload['dest_port']} | {resp.status_code}")


def send_dns_log(rows):
    for r in rows:
        payload = {
            "log_type": "dns",
            "ts": r.get("ts", ""),
            "src_ip": clean(r.get("id.orig_h")),
            "src_port": int(r["id.orig_p"]) if clean(r.get("id.orig_p")) else None,
            "dest_ip": clean(r.get("id.resp_h")),
            "dest_port": int(r["id.resp_p"]) if clean(r.get("id.resp_p")) else None,
            "proto": clean(r.get("proto")),
            "query": clean(r.get("query")),
        }
        resp = requests.post(NETWORKTRACE_URL, json=payload, timeout=3)
        print(f"[dns] query={payload['query']} | {resp.status_code}")


def send_http_log(rows):
    for r in rows:
        payload = {
            "log_type": "http",
            "ts": r.get("ts", ""),
            "src_ip": clean(r.get("id.orig_h")),
            "src_port": int(r["id.orig_p"]) if clean(r.get("id.orig_p")) else None,
            "dest_ip": clean(r.get("id.resp_h")),
            "dest_port": int(r["id.resp_p"]) if clean(r.get("id.resp_p")) else None,
            "host": clean(r.get("host")),
            "uri": clean(r.get("uri")),
        }
        resp = requests.post(NETWORKTRACE_URL, json=payload, timeout=3)
        print(f"[http] host={payload['host']} uri={payload['uri']} | {resp.status_code}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python zeek_parser.py <path_to_zeek_logs_folder>")
        sys.exit(1)

    logs_dir = sys.argv[1]

    import os
    conn_path = os.path.join(logs_dir, "conn.log")
    dns_path = os.path.join(logs_dir, "dns.log")
    http_path = os.path.join(logs_dir, "http.log")

    if os.path.exists(conn_path):
        send_conn_log(parse_zeek_log(conn_path))
    if os.path.exists(dns_path):
        send_dns_log(parse_zeek_log(dns_path))
    if os.path.exists(http_path):
        send_http_log(parse_zeek_log(http_path))

    print("Done.")