# NetworkTrace Investigation Report
**Investigation ID:** 1
**URL:** http://example-phishing-test.com/login
**Domain:** example-phishing-test.com
**Generated:** 2026-11-14T09:42:49.072789

## 1. PhishGuard Detection
- **Risk level:** RED
- **Detected at:** 2026-11-07T10:00:00
- **Confidence:** Confirmed

## 2. Network Evidence (Zeek / Suricata / Wazuh)
- **Confidence:** Confirmed
- **Zeek records:** 2
  - [dns] 192.168.0.100 -> 8.8.8.8:53 query=example-phishing-test.com 
  - [http] 192.168.0.100 -> 93.184.216.34:80  host=example-phishing-test.com
- **Wazuh/Suricata alerts:** 1
  - [NetworkTrace TEST ALERT - traffic to test host] severity=3 192.168.0.102 -> 8.8.8.8:80

## 3. Source Device Trace
- **Confidence:** Strongly associated
- **Device:** FIREWALL-9FWOCM2 (192.168.0.107)
- **Destination:** example-phishing-test.com
- **Hops found:** 0

## 4. Infrastructure Intelligence (DNS / WHOIS / ASN / TLS)
- **Confidence:** Confirmed absence (no resolvable infrastructure found)
- **IP:** N/A
- **DNS A records:** []
- **DNS NS records:** []
- **WHOIS:** No record found / lookup error
- **ASN:** No data (no resolvable IP)
- **TLS:** No certificate retrieved (host unreachable)

## 5. Attacker Attribution
- **Status:** Unknown
- **Reasoning:** Not determinable from network-layer evidence alone. Identifying the sender of a URL requires platform-side data and legal process, which is outside the scope of network forensics.

---
*This report was generated automatically by NetworkTrace. Confidence levels reflect evidence strength from independent sources, not legal or definitive proof of attribution.*