import sys
import json
import requests
from datetime import datetime

NETWORKTRACE_URL = "http://127.0.0.1:8010/full-report"


def fetch_report(investigation_id):
    resp = requests.get(f"{NETWORKTRACE_URL}/{investigation_id}", timeout=10)
    resp.raise_for_status()
    return resp.json()


def render_markdown(report):
    lines = []
    lines.append(f"# NetworkTrace Investigation Report")
    lines.append(f"**Investigation ID:** {report['investigation_id']}")
    lines.append(f"**URL:** {report['url']}")
    lines.append(f"**Domain:** {report['domain']}")
    lines.append(f"**Generated:** {datetime.utcnow().isoformat()}")
    lines.append("")

    pg = report["phishguard_verdict"]
    lines.append("## 1. PhishGuard Detection")
    lines.append(f"- **Risk level:** {pg['risk_level']}")
    lines.append(f"- **Detected at:** {pg['detected_at']}")
    lines.append(f"- **Confidence:** {pg['confidence']}")
    lines.append("")

    ne = report["network_evidence"]
    lines.append("## 2. Network Evidence (Zeek / Suricata / Wazuh)")
    lines.append(f"- **Confidence:** {ne['confidence']}")
    lines.append(f"- **Zeek records:** {len(ne['zeek'])}")
    for z in ne["zeek"]:
        lines.append(f"  - [{z['log_type']}] {z.get('src_ip')} -> {z.get('dest_ip')}:{z.get('dest_port')} "
                      f"{'query=' + z['query'] if z.get('query') else ''} {'host=' + z['host'] if z.get('host') else ''}")
    lines.append(f"- **Wazuh/Suricata alerts:** {len(ne['wazuh_suricata'])}")
    for w in ne["wazuh_suricata"]:
        lines.append(f"  - [{w['signature']}] severity={w.get('severity')} {w.get('src_ip')} -> {w.get('dest_ip')}:{w.get('dest_port')}")
    lines.append("")

    st = report["source_trace"]
    lines.append("## 3. Source Device Trace")
    lines.append(f"- **Confidence:** {st['confidence']}")
    if st["latest_trace"]:
        t = st["latest_trace"]
        lines.append(f"- **Device:** {t['device_hostname']} ({t['device_ip']})")
        lines.append(f"- **Destination:** {t['destination']}")
        lines.append(f"- **Hops found:** {len(t.get('hops', []))}")
        for hop in t.get("hops", []):
            lines.append(f"  - Hop {hop['hop_number']}: {hop['hop_ip']}")
    else:
        lines.append("- No trace recorded.")
    lines.append("")

    infra = report["infrastructure"]
    lines.append("## 4. Infrastructure Intelligence (DNS / WHOIS / ASN / TLS)")
    lines.append(f"- **Confidence:** {infra['confidence']}")
    if infra["details"]:
        d = infra["details"]
        lines.append(f"- **IP:** {d.get('ip') or 'N/A'}")
        dns = d.get("dns_json", {})
        lines.append(f"- **DNS A records:** {dns.get('A', [])}")
        lines.append(f"- **DNS NS records:** {dns.get('NS', [])}")
        whois_info = d.get("whois_json", {})
        if "error" not in whois_info:
            lines.append(f"- **Registrar:** {whois_info.get('registrar')}")
            lines.append(f"- **Creation date:** {whois_info.get('creation_date')}")
        else:
            lines.append(f"- **WHOIS:** No record found / lookup error")
        asn = d.get("asn_json", {})
        if "error" not in asn:
            lines.append(f"- **ASN:** {asn.get('asn')} ({asn.get('asn_description')})")
            lines.append(f"- **Country:** {asn.get('country')}")
        else:
            lines.append(f"- **ASN:** No data (no resolvable IP)")
        tls = d.get("tls_json", {})
        if "error" not in tls:
            lines.append(f"- **TLS Issuer:** {tls.get('issuer')}")
        else:
            lines.append(f"- **TLS:** No certificate retrieved (host unreachable)")
    else:
        lines.append("- No infrastructure data recorded.")
    lines.append("")

    attr = report["attacker_attribution"]
    lines.append("## 5. Attacker Attribution")
    lines.append(f"- **Status:** {attr['status']}")
    lines.append(f"- **Reasoning:** {attr['reason']}")
    lines.append("")

    lines.append("---")
    lines.append("*This report was generated automatically by NetworkTrace. "
                  "Confidence levels reflect evidence strength from independent sources, "
                  "not legal or definitive proof of attribution.*")

    return "\n".join(lines)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python report_generator.py <investigation_id>")
        sys.exit(1)

    investigation_id = sys.argv[1]
    report = fetch_report(investigation_id)
    markdown = render_markdown(report)

    filename = f"investigation_report_{investigation_id}.md"
    with open(filename, "w", encoding="utf-8") as f:
        f.write(markdown)

    print(f"Report saved to {filename}")
    print()
    print(markdown)