"""
Investigates a domain's infrastructure: DNS, WHOIS, ASN/hosting, TLS cert.
Sends results to NetworkTrace's /infra-intel endpoint.

Usage:
    python infra_intel.py <domain>
"""

import sys
import json
import ssl
import socket
import requests
import dns.resolver
import whois
from ipwhois import IPWhois
from urllib.parse import urlparse

NETWORKTRACE_URL = "http://127.0.0.1:8010/infra-intel"


def normalize_domain(url_or_domain):
    if "://" in url_or_domain:
        return urlparse(url_or_domain).hostname
    return url_or_domain.split("/")[0]


def get_dns_records(domain):
    records = {}
    for rtype in ["A", "AAAA", "NS", "MX", "CNAME"]:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records[rtype] = [r.to_text() for r in answers]
        except Exception:
            records[rtype] = []
    return records


def get_whois_info(domain):
    try:
        w = whois.whois(domain)
        return {
            "registrar": str(w.registrar) if w.registrar else None,
            "creation_date": str(w.creation_date) if w.creation_date else None,
            "expiration_date": str(w.expiration_date) if w.expiration_date else None,
            "name_servers": [str(ns) for ns in w.name_servers] if w.name_servers else [],
        }
    except Exception as e:
        return {"error": str(e)}


def get_asn_info(ip):
    try:
        obj = IPWhois(ip)
        result = obj.lookup_rdap(depth=1)
        return {
            "asn": result.get("asn"),
            "asn_description": result.get("asn_description"),
            "network_name": result.get("network", {}).get("name"),
            "country": result.get("asn_country_code"),
        }
    except Exception as e:
        return {"error": str(e)}


def get_tls_info(domain):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                return {
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "valid_from": cert.get("notBefore"),
                    "valid_to": cert.get("notAfter"),
                    "san": cert.get("subjectAltName", []),
                }
    except Exception as e:
        return {"error": str(e)}


def investigate(domain):
    dns_records = get_dns_records(domain)
    whois_info = get_whois_info(domain)
    a_records = dns_records.get("A", [])
    ip = a_records[0] if a_records else None
    asn_info = get_asn_info(ip) if ip else {"error": "no A record"}
    tls_info = get_tls_info(domain)

    return {
        "domain": domain,
        "dns": dns_records,
        "whois": whois_info,
        "ip": ip,
        "asn": asn_info,
        "tls": tls_info,
        "geolocation": get_geolocation(ip) if ip else {"error": "no IP available"},
    }


def send_to_networktrace(result):
    resp = requests.post(NETWORKTRACE_URL, json=result, timeout=10)
    print(f"Stored | {resp.status_code} | {resp.text}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python infra_intel.py <domain_or_url>")
        sys.exit(1)

    domain = normalize_domain(sys.argv[1])
    print(f"Investigating: {domain}")
    result = investigate(domain)
    print(json.dumps(result, indent=2, default=str))
    send_to_networktrace(result)
    
def get_geolocation(ip):
    if not ip:
        return {"error": "no IP available"}
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        data = resp.json()
        if data.get("status") == "success":
            return {
                "country": data.get("country"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "isp": data.get("isp"),
            }
        return {"error": "lookup failed"}
    except Exception as e:
        return {"error": str(e)}