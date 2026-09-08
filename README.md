## UNDER DEVELOPMENT 

# fortQRF v2

Multi-source, cross-platform, passive IP intelligence CLI.

## What changed

v2 queries multiple independent public IP-geolocation sources and compares
their coordinates instead of trusting a single result.

It reports:

- IPv4 / IPv6
- Reverse DNS
- City / region / country
- Latitude / longitude
- ISP / organization
- ASN
- RDAP information
- Provider-by-provider coordinates
- Coordinate spread in kilometers
- A simple agreement indicator
- Map link
- JSON output

### Important accuracy limitation

This is **IP geolocation, not GPS**. IP addresses do not contain a device's
satellite GPS coordinates. Even high-quality commercial GeoIP services state
that their latitude/longitude represents an approximate area and should not
be treated as a street address or exact household location.

fortQRF therefore reports provider disagreement and a geographic spread rather
than pretending that a coordinate is exact.

## Install

### Windows / VS Code PowerShell

```powershell
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
```

### Linux/macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

## Run

```bash
python fortqrf.py 8.8.8.8
```

JSON:

```bash
python fortqrf.py 8.8.8.8 --json
```

Quiet JSON:

```bash
python fortqrf.py 8.8.8.8 --quiet --json
```

## Design

```text
                 +--> ipwho.is
IP ---> validate +--> ipapi.co     ---> coordinate comparison
                 +--> ipinfo.io
                 +--> RDAP
                 +--> Reverse DNS
```

The tool is passive and does not perform port scanning, exploitation,
credential attacks, traffic interception, GPS extraction, or evasion.

## Author

Chirag Singh
