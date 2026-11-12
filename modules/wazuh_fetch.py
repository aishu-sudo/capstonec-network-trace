"""
Pulls recent Suricata alerts from Wazuh's indexer (OpenSearch) and
forwards them to NetworkTrace's /wazuh-evidence endpoint.

Usage:
    python wazuh_fetch.py
"""

import requests
import urllib3

urllib3.disable_warnings()

INDEXER_URL = "https://localhost:9200/wazuh-alerts-*/_search"
INDEXER_AUTH = ("admin", "SecretPassword")   # <-- update with your real indexer password
NETWORKTRACE_URL = "http://127.0.0.1:8010/wazuh-evidence"

QUERY = {
    "size": 50,
    "sort": [{"timestamp": {"order": "desc"}}],
    "query": {
        "term": {"data.event_type": "alert"}
    }
}


def fetch_alerts():
    resp = requests.get(INDEXER_URL, auth=INDEXER_AUTH, json=QUERY, verify=False, timeout=10)
    resp.raise_for_status()
    return resp.json()["hits"]["hits"]


def forward_to_networktrace(hits):
    for hit in hits:
        src = hit["_source"]
        data = src.get("data", {})
        alert = data.get("alert", {})
        payload = {
            "alert_id": hit["_id"],
            "signature": alert.get("signature", "unknown"),
            "severity": int(alert.get("severity")) if alert.get("severity") else None,
            "src_ip": data.get("src_ip"),
            "dest_ip": data.get("dest_ip"),
            "dest_port": int(data.get("dest_port")) if data.get("dest_port") else None,
            "timestamp": src.get("timestamp", ""),
        }
        resp = requests.post(NETWORKTRACE_URL, json=payload, timeout=5)
        print(f"[wazuh] {payload['signature']} ({payload['src_ip']} -> {payload['dest_ip']}) | {resp.status_code}")


if __name__ == "__main__":
    hits = fetch_alerts()
    print(f"Fetched {len(hits)} alerts from Wazuh indexer")
    forward_to_networktrace(hits)
    print("Done.")