# NetworkTrace Investigation Report
**Investigation ID:** 4
**URL:** http://verify-login-secure-test.tk/account
**Domain:** verify-login-secure-test.tk
**Generated:** 2026-11-14T09:51:36.622349

## 1. PhishGuard Detection
- **Risk level:** RED
- **Detected at:** 2026-11-14T09:45:26.665502
- **Confidence:** Confirmed

## 2. Network Evidence (Zeek / Suricata / Wazuh)
- **Confidence:** Confirmed
- **Zeek records:** 2
  - [dns] 192.168.0.107 -> 8.8.8.8:53 query=verify-login-secure-test.tk 
  - [http] 192.168.0.107 -> 8.8.8.8:80  host=verify-login-secure-test.tk
- **Wazuh/Suricata alerts:** 4
  - [NetworkTrace TEST ALERT - traffic to test host] severity=3 192.168.0.107 -> 8.8.8.8:80
  - [NetworkTrace TEST ALERT - traffic to test host] severity=3 192.168.0.107 -> 8.8.8.8:53
  - [ET DNS Query to a .tk domain - Likely Hostile] severity=2 192.168.0.107 -> 8.8.8.8:53
  - [NetworkTrace TEST ALERT - traffic to test host] severity=3 192.168.0.102 -> 8.8.8.8:80

## 3. Source Device Trace
- **Confidence:** Strongly associated
- **Device:** FIREWALL-9FWOCM2 (192.168.0.107)
- **Destination:** verify-login-secure-test.tk
- **Hops found:** 0

## 4. Infrastructure Intelligence (DNS / WHOIS / ASN / TLS)
- **Confidence:** Confirmed absence (no resolvable infrastructure found)
- **IP:** N/A
- **DNS A records:** []
- **DNS NS records:** []
- **Registrar:** None
- **Creation date:** None
- **ASN:** No data (no resolvable IP)
- **TLS:** No certificate retrieved (host unreachable)

## 5. Attacker Attribution
- **Status:** Unknown
- **Reasoning:** Not determinable from network-layer evidence alone. Identifying the sender of a URL requires platform-side data and legal process, which is outside the scope of network forensics.

---
*This report was generated automatically by NetworkTrace. Confidence levels reflect evidence strength from independent sources, not legal or definitive proof of attribution.*