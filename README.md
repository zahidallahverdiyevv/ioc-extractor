# IOC Extractor

A command-line tool that pulls **Indicators of Compromise (IOCs)** out of threat intel reports, phishing emails and log files. It's useful for SOC analysts who need to move indicators into a SIEM, a blocklist or a ticket quickly.

## Features

- Extracts **IPv4, domains, URLs, emails, MD5, SHA1, SHA256 and CVE IDs**
- Understands **defanged** indicators (`hxxps://`, `evil[.]com`, `1.2.3[.]4`)
- Can **defang** output for safe sharing in reports and chats
- Filters out **private/internal IPs** by default (`--include-private` keeps them)
- Drops false-positive "domains" that are really file names (`invoice.exe`, `report.pdf`)
- Output as **table, JSON or CSV**, so it's ready for Wazuh/ELK lookups or blocklists
- Pure Python standard library, no dependencies

## Usage

```bash
python ioc_extractor.py samples/threat_report.txt
python ioc_extractor.py samples/threat_report.txt -f json -o iocs.json
python ioc_extractor.py samples/threat_report.txt -f csv --defang
cat email.eml | python ioc_extractor.py
```

## Example output

```
Found 12 indicators

[URL] (2)
  http://update-service-cdn.xyz/gate.php
  https://secure-invoice-portal.com/login/verify.php?id=8812

[IPV4] (2)
  185.220.101.45
  45.142.212.100
...
```

## Roadmap

- [ ] Enrich IOCs with VirusTotal / AbuseIPDB reputation
- [ ] IPv6 support
- [ ] Export as STIX 2.1 bundle

> The sample data in `samples/` is fictional and for testing only.
