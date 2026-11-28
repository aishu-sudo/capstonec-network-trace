<div align="center">

# 🛡️ NetworkTrace: Network Investigation & Digital Forensics Engine

[![Network Forensics](https://img.shields.io/badge/Network-Digital_Forensics-2563EB?style=for-the-badge&logo=wireshark&logoColor=white)](https://www.wireshark.org/)
[![Python FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Zeek](https://img.shields.io/badge/Network_Monitoring-Zeek-4B9CD3?style=for-the-badge)](https://zeek.org/)
[![Suricata](https://img.shields.io/badge/IDS-Suricata-EF4444?style=for-the-badge)](https://suricata.io/)
[![Wazuh](https://img.shields.io/badge/Security-Wazuh-5B4BDB?style=for-the-badge)](https://wazuh.com/)
[![Database](https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org/)
[![Python](https://img.shields.io/badge/Language-Python_3-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org/)

> **Project:** NetworkTrace – Network Investigation & Digital Forensics Subsystem of PhishScope  
> **Parent Project:** [PhishScope](https://github.com/aishu-sudo/PhishScope)  
> **Technology:** Python • FastAPI • SQLite • Zeek • Suricata • Wazuh • Docker

---
<div align="left">
## 📌 Overview & Research Problem

Modern phishing attacks frequently involve suspicious hosting infrastructure, malicious DNS resolution, deceptive network communication, and compromised web services. Traditional URL-based detection alone cannot provide sufficient visibility into the underlying network infrastructure or associated security events.

**NetworkTrace** is a network investigation and digital forensics subsystem developed as part of PhishScope. It extends phishing detection by collecting, analyzing, correlating, and organizing network-level evidence associated with suspicious URLs and domains.

The system combines five major investigation layers:

1. **Source Network Tracing:** Identifies the local device hostname, private IP, public IP, destination, and intermediate traceroute hops.
2. **Infrastructure Intelligence:** Collects DNS records, WHOIS registration information, ASN details, hosting information, TLS certificate metadata, and IP geolocation.
3. **Network Traffic Analysis:** Uses Zeek to process DNS, HTTP, and connection logs and extract communication evidence.
4. **Intrusion Detection Integration:** Processes Suricata alerts and retrieves security alert information through the Wazuh indexer.
5. **Digital Forensic Reporting:** Correlates investigation records and generates structured Markdown investigation reports.

NetworkTrace transforms a phishing detection event into a broader network investigation by connecting domain intelligence, source tracing, network telemetry, and intrusion detection evidence.

---

</div>
<div align="left">
## 🌐 Core Features & Investigation Capabilities

### 🔍 1. Source Network Tracing

NetworkTrace investigates the network path between the source device and a target domain or IP address.

**Implemented capabilities:**

- Retrieves the local device hostname.
- Identifies the local private IP address.
- Retrieves the public IP address using an external IP lookup service.
- Executes Windows `tracert` for destination investigation.
- Extracts intermediate routing hops from traceroute output.
- Records hop numbers and corresponding IP addresses.
- Stores destination and source-device information in the backend.

**Technologies:** Python Socket • Subprocess • Requests • Windows Tracert

### 🌍 2. Infrastructure Intelligence & OSINT

The infrastructure intelligence module investigates the technical infrastructure associated with a suspicious domain.

**DNS Investigation**
- A record
- AAAA record
- NS record
- MX record
- CNAME record

**WHOIS Investigation**
- Domain registrar
- Domain creation date
- Domain expiration date
- Authoritative name servers

**ASN & Hosting Investigation**
- Autonomous System Number (ASN)
- ASN description
- Network or hosting organization name
- ASN country information

**TLS Certificate Investigation**
- Certificate issuer
- Certificate subject
- Certificate validity period
- Subject Alternative Names (SAN)

**IP Geolocation**
- Country
- Region
- City
- Latitude and longitude
- Internet Service Provider (ISP)

**Technologies:** Python • dnspython • python-whois • IPWhois/RDAP • SSL • Socket • ip-api

### ⚡ 3. Multi-Hop Traceroute Analysis

NetworkTrace uses traceroute to examine the path between the source device and the investigated destination.

The investigation records:

- Destination hostname or IP address.
- Source hostname and private IP.
- Public IP information.
- Intermediate hop numbers.
- Intermediate hop IP addresses.
- Total discovered hops.
- Trace timestamps.

This provides network-path visibility and helps analysts examine the infrastructure through which traffic travels.

### 🛡️ 4. Zeek Network Traffic Analysis

NetworkTrace integrates Zeek network monitoring logs to collect communication-level evidence.

**Supported log types:**

| Zeek Log | Investigation Purpose |
|---|---|
| `conn.log` | Source/destination IP, ports, protocol and connection metadata |
| `dns.log` | DNS queries, source information and destination information |
| `http.log` | HTTP hostnames, request URIs and communication metadata |

**Implemented processing:**

- Reads Zeek tab-separated ASCII logs.
- Extracts fields from the `#fields` header.
- Parses connection, DNS, and HTTP records.
- Normalizes missing values.
- Converts network ports into integer values.
- Sends parsed evidence to the FastAPI backend.
- Associates matching domain-related evidence with investigations.

**Technologies:** Zeek • Python • Log Parsing • FastAPI • SQLite

### 🚨 5. Suricata Intrusion Detection Integration

Suricata is integrated into the investigation pipeline to inspect packet-capture traffic and produce IDS evidence.

**Implemented capabilities:**

- Generates investigation-specific PCAP files using Scapy.
- Creates DNS and HTTP request traffic for analysis.
- Executes Suricata against PCAP files through Docker.
- Uses configured Suricata detection rules.
- Generates `fast.log` and `eve.json` telemetry.
- Extracts alert signatures, severity, source IP, destination IP, destination port, and timestamps.
- Stores Suricata alert evidence in the NetworkTrace database.
- Prevents duplicate ingestion of the same generated alert identifier.

**Technologies:** Suricata • Scapy • Docker • PCAP • EVE JSON • SQLite

### 🔐 6. Wazuh Security Alert Integration

NetworkTrace retrieves security alert information from the Wazuh indexer using its OpenSearch-compatible API.

**Implemented capabilities:**

- Connects to the Wazuh alerts index.
- Retrieves recent security alert records.
- Extracts alert identifiers and signatures.
- Collects alert severity.
- Extracts source and destination IP information.
- Retrieves destination port and timestamps.
- Forwards alert evidence to the NetworkTrace FastAPI backend.
- Associates alerts with relevant investigations through matching network evidence.

**Technologies:** Wazuh • OpenSearch API • Python Requests • JSON • FastAPI

### 📄 7. Digital Forensic Investigation & Reporting

NetworkTrace combines collected investigation evidence into a structured forensic dossier.

**Report sections:**

1. PhishGuard Detection Verdict
2. Network Evidence (Zeek / Suricata / Wazuh)
3. Source Device Trace
4. Infrastructure Intelligence (DNS / WHOIS / ASN / TLS)
5. Attacker Attribution and Investigation Reasoning

**Implemented reporting capabilities:**

- Retrieves investigation information from the backend.
- Collects associated network evidence.
- Includes source tracing and infrastructure information.
- Summarizes available IDS alerts.
- Displays investigation confidence fields and attribution reasoning returned by the backend.
- Generates a downloadable Markdown report.

The report provides an organized view of collected evidence to support security analysis. Attribution is evidence-based and should not be treated as definitive identification of an attacker.

---

## 🌟 System Architecture & Investigation Workflow

</div>
NetworkTrace follows a multi-stage investigation architecture.

```text
                 +--------------------------------------+
                 |          PhishScope Detection        |
                 |       Suspicious URL / Domain         |
                 +------------------+-------------------+
                                    |
                                    v
                 +--------------------------------------+
                 |         NetworkTrace FastAPI         |
                 |       Investigation Management       |
                 +------------------+-------------------+
                                    |
                    +---------------+---------------+
                    |               |               |
                    v               v               v
             +-------------+ +-------------+ +-------------+
             | Source Trace| | Infrastructure| | Network     |
             |             | | Intelligence  | | Analysis    |
             +------+------+ +------+------+ +------+------+
                    |               |               |
                    v               v               v
             +-------------+ +-------------+ +-------------+
             | Hostname    | | DNS         | | Zeek        |
             | Private IP  | | WHOIS       | | conn.log    |
             | Public IP   | | ASN / RDAP  | | dns.log     |
             | Traceroute  | | TLS         | | http.log    |
             | Hops        | | Geolocation | |             |
             +------+------+ +------+------+ +------+------+
                    |               |               |
                    +---------------+---------------+
                                    |
                                    v
                 +--------------------------------------+
                 |       Intrusion Detection Layer      |
                 +------------------+-------------------+
                                    |
                         +----------+----------+
                         |                     |
                         v                     v
                  +-------------+       +-------------+
                  |  Suricata   |       |    Wazuh    |
                  |  PCAP / IDS |       | Alert Index |
                  |  EVE JSON   |       | Integration |
                  +------+------+       +------+------+
                         |                     |
                         +----------+----------+
                                    |
                                    v
                 +--------------------------------------+
                 |          Evidence Correlation        |
                 |          SQLite Database             |
                 +------------------+-------------------+
                                    |
                                    v
                 +--------------------------------------+
                 |       Full Investigation Report      |
                 |    Markdown Forensic Documentation   |
                 +--------------------------------------+
```

---

## 🔄 Automated Investigation Pipeline

When PhishScope sends a suspicious URL detection event, NetworkTrace follows this workflow:

| Stage | Process | Output |
|---|---|---|
| 01 | Receive detection event | Investigation record |
| 02 | Normalize target URL | Extracted domain |
| 03 | Infrastructure investigation | DNS, WHOIS, ASN, TLS, Geo |
| 04 | Source tracing | Hostname, IP, traceroute hops |
| 05 | Generate investigation PCAP | PCAP file |
| 06 | Execute Zeek | DNS and HTTP logs |
| 07 | Execute Suricata | IDS alerts and EVE JSON |
| 08 | Retrieve Wazuh alerts | Security alert evidence |
| 09 | Correlate collected records | Investigation dossier |
| 10 | Generate report | Markdown forensic report |

The backend schedules enrichment after receiving a new investigation event. Infrastructure/source tracing and network analysis are handled as separate investigation stages.

---

## 🗄️ Database & Evidence Management

NetworkTrace uses SQLite to store investigation records and associated forensic evidence.

### Main Database Tables

| Table | Stored Information |
|---|---|
| `investigations` | Event ID, target URL, risk level, detection time, device information |
| `source_trace` | Hostname, private IP, public IP, destination, traceroute hops |
| `infra_intel` | DNS, WHOIS, IP, ASN, TLS and geolocation information |
| `zeek_evidence` | Connection, DNS and HTTP evidence |
| `wazuh_evidence` | IDS alert signatures, severity, IPs and timestamps |
| `url_origin` | Source application and investigation notes |

### Evidence Correlation

NetworkTrace associates evidence with investigations using domain matching and network destination IP information.

This allows collected network telemetry and infrastructure information to be presented together during an investigation.

---

## 🔌 FastAPI Backend & API Endpoints

NetworkTrace exposes REST API endpoints for investigation management, evidence ingestion, infrastructure intelligence, and forensic reporting.

| HTTP Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Backend health/status |
| POST | `/investigate` | Receive a phishing detection event |
| GET | `/investigations` | Retrieve investigation records |
| DELETE | `/investigations/{id}` | Delete an investigation and associated evidence |
| POST | `/source-trace` | Store source tracing information |
| GET | `/source-trace` | Retrieve source trace records |
| POST | `/infra-intel` | Store infrastructure intelligence |
| GET | `/infra-intel` | Retrieve infrastructure records |
| POST | `/zeek-evidence` | Store Zeek network evidence |
| GET | `/zeek-evidence` | Retrieve Zeek evidence |
| POST | `/wazuh-evidence` | Store Wazuh/Suricata alert evidence |
| GET | `/wazuh-evidence` | Retrieve security alert records |
| POST | `/url-origin` | Store URL source information |
| GET | `/url-origin/{id}` | Retrieve URL origin information |
| POST | `/investigate-full/{id}` | Run infrastructure and source tracing |
| POST | `/investigate-network/{id}` | Execute network telemetry investigation |
| GET | `/analyze-domain?q={domain}` | Analyze a domain and retrieve its investigation report |
| GET | `/full-report/{id}` | Retrieve the complete correlated investigation report |

**Backend Framework:** FastAPI  
**Database:** SQLite  
**Data Format:** JSON  
**Integration:** Python Requests / REST API

---

## 📁 Repository Structure

```text
NetworkTrace/
│
├── backend/
│   ├── main.py
│   │   └── FastAPI application, API endpoints,
│   │       investigation orchestration and evidence storage
│   │
│   ├── networktrace.db
│   │   └── SQLite investigation database
│   │
│   ├── cleanup.py
│   │   └── Investigation database cleanup utility
│   │
│   ├── reset_tables.py
│   │   └── Database table reset utility
│   │
│   └── static/
│       └── index.html
│
├── modules/
│   ├── source_trace.py
│   │   └── Local/public IP identification and traceroute
│   │
│   ├── infra_intel.py
│   │   └── DNS, WHOIS, ASN, TLS and geolocation
│   │
│   ├── zeek_parser.py
│   │   └── Zeek connection, DNS and HTTP log processing
│   │
│   ├── wazuh_fetch.py
│   │   └── Wazuh indexer alert retrieval and forwarding
│   │
│   └── report_generator.py
│       └── Markdown forensic report generation
│
├── logs/
│   ├── zeek/
│   │   ├── conn.log
│   │   ├── dns.log
│   │   ├── http.log
│   │   ├── packet_filter.log
│   │   └── weird.log
│   │
│   └── suricata/
│       ├── eve.json
│       ├── fast.log
│       ├── stats.log
│       └── suricata.log
│
├── integrations/
│   ├── zeek/
│   │   └── Zeek integration configuration
│   │
│   └── suricata/
│       ├── suricata.yaml
│       ├── classification.config
│       ├── reference.config
│       ├── threshold.config
│       └── rules/
│           ├── combined.rules
│           ├── local.rules
│           └── suricata.rules
│
└── README.md
```

---
<div align="left">
## 💻 Quick Start & Installation

### 1. Clone the Repository

```bash
git clone https://github.com/aishu-sudo/PhishScope.git
cd PhishScope
```

### 2. Create Python Virtual Environment

```bash
python -m venv venv
```

**Windows:**

```powershell
venv\Scripts\activate
```

**Linux:**

```bash
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install fastapi uvicorn requests dnspython python-whois ipwhois
pip install scapy
```

Additional system requirements include:

- Python 3
- Docker
- Zeek Docker image
- Suricata Docker image
- Wazuh indexer (for Wazuh alert retrieval)
- Windows traceroute (`tracert`) for the supplied source tracing implementation

### 4. Start NetworkTrace Backend

```bash
cd backend
uvicorn main:app --host 0.0.0.0 --port 8010 --reload
```

Backend status:

```text
http://127.0.0.1:8010/
```

FastAPI documentation:

```text
http://127.0.0.1:8010/docs
```

### 5. Run Infrastructure Investigation

```bash
cd modules
python infra_intel.py example.com
```

### 6. Run Source Network Tracing

```bash
python source_trace.py example.com
```

### 7. Process Zeek Logs

```bash
python zeek_parser.py ../logs/zeek
```

### 8. Generate Forensic Report

```bash
python report_generator.py 1
```

The report generator saves the investigation as a Markdown file.

**Note:** Configure the Wazuh indexer credentials, Docker services, filesystem paths, and integration dependencies before running the complete automated pipeline. The supplied source tracing module uses Windows `tracert`.

---

## 🔬 Investigation Technologies

| Component | Technology | Responsibility |
|---|---|---|
| Backend | Python FastAPI | Investigation orchestration |
| Database | SQLite | Evidence persistence |
| Source Tracing | Socket / Tracert | Device and route investigation |
| Infrastructure | DNS / WHOIS / RDAP | Domain and IP intelligence |
| TLS Analysis | Python SSL | Certificate investigation |
| Geolocation | IP-API | IP location and ISP information |
| Traffic Analysis | Zeek | Network traffic metadata |
| Intrusion Detection | Suricata | Packet inspection and IDS alerts |
| Security Monitoring | Wazuh | Alert retrieval |
| PCAP Generation | Scapy | Investigation traffic generation |
| Containerization | Docker | Zeek and Suricata execution |
| Reporting | Python / Markdown | Forensic dossier generation |

---

## 👩‍💻 Development Contribution

Developed as part of the PhishScope Cybersecurity Capstone Project.

**Jannatul Ferdaus Oishi** — NetworkTrace Development, Network Investigation & Digital Forensics.

**Key Engineering Contributions:**

- Designed and implemented the NetworkTrace FastAPI backend and investigation management workflow.
- Developed source network tracing for hostname, private IP, public IP and multi-hop traceroute collection.
- Implemented infrastructure intelligence using DNS, WHOIS, IPWhois/RDAP, TLS certificate inspection and IP geolocation.
- Developed Zeek log parsing and evidence ingestion for connection, DNS and HTTP telemetry.
- Integrated Suricata packet-capture inspection and IDS alert ingestion.
- Implemented Wazuh indexer alert retrieval and forwarding to the NetworkTrace backend.
- Designed SQLite evidence storage for investigations, source traces, infrastructure records, Zeek telemetry and IDS alerts.
- Developed investigation correlation and structured forensic Markdown report generation.
- Integrated network investigation workflows with PhishScope detection events.

---

## 🚀 Future Development Roadmap

- [ ] Advanced BGP prefix validation and routing intelligence.
- [ ] Automated malicious ASN and hosting reputation enrichment.
- [ ] Enhanced traceroute RTT measurement and hop-level analysis.
- [ ] Advanced correlation between Zeek, Suricata and Wazuh events.
- [ ] Automated investigation evidence integrity verification.
- [ ] PDF forensic dossier export.
- [ ] Enhanced evidence timeline visualization.
- [ ] Improved domain-to-network infrastructure relationship mapping.
- [ ] Production-grade asynchronous enrichment and task management.

---

## 📜 Project Information

**Project Name:** NetworkTrace  
**Parent System:** PhishScope  
**Project Type:** Cybersecurity Capstone Project  
**Primary Domain:** Network Security & Digital Forensics  
**Backend Framework:** FastAPI  
**Database:** SQLite  
**Core Integrations:** Zeek, Suricata and Wazuh
</div>
**Keywords:** Network Forensics, Network Tracing, Traceroute, Infrastructure Intelligence, DNS Investigation, WHOIS, ASN, TLS Analysis, Zeek, Suricata, Wazuh, IDS Integration, PCAP Analysis, Digital Forensics, Cybersecurity Investigation.

</div>
