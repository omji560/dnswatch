# DNSWatch

> **DNS Traffic Analyzer & Exfiltration Detector**  
> A C++ CLI security tool that captures live DNS traffic using raw sockets, parses the DNS wire format manually per RFC 1035, and detects DNS tunneling, C2 beaconing, and blocklisted domains in real time.

---

## Why This Matters

DNS (port 53) is almost never blocked by firewalls — attackers exploit this to:
- **Exfiltrate data** by encoding it inside DNS subdomains (DNS tunneling — tools like dnscat2, iodine)
- **Communicate with malware** through repeated DNS queries to C2 servers (beaconing)
- **Bypass security controls** that only inspect HTTP/HTTPS traffic

Commercial tools like Cisco Umbrella and Palo Alto DNS Security address this — DNSWatch is a from-scratch implementation of the same core detection techniques.

---

## Features

| Feature | Description |
|---|---|
| Raw socket capture | Captures DNS at the Ethernet frame level using `AF_PACKET` — no libpcap |
| RFC 1035 parser | Manually decodes DNS wire format including pointer compression |
| Tunneling detection | Shannon entropy analysis on subdomains flags encoded tunnel payloads |
| Beaconing detection | Sliding window frequency analysis detects C2 check-ins |
| Blocklist checker | Cross-references domains against a local threat intel feed |
| SIEM-ready JSON logs | Structured output directly ingestible by Wazuh, Splunk, or Elastic |

---

## Build

```bash
# Install dependencies (Kali/Ubuntu)
sudo apt update && sudo apt install -y g++ cmake make

# Clone and build
git clone https://github.com/omji560/dnswatch
cd dnswatch
mkdir build && cd build
cmake ..
make -j4
```

---

## Usage

> Must run with `sudo` — raw sockets require root.

```bash
# Basic verbose capture on wlan0
sudo ./build/dnswatch -i wlan0 -v

# Full options with blocklist and custom log file
sudo ./build/dnswatch -i wlan0 -o /tmp/dns_alerts.json -b blocklist/domains.txt -v

# Tune detection thresholds
sudo ./build/dnswatch -i eth0 -e 3.2 -t 5 -v
```

| Flag | Description | Default |
|---|---|---|
| `-i <interface>` | Network interface | `eth0` |
| `-o <file>` | JSON log output | `logs/dnswatch.json` |
| `-b <file>` | Blocklist file | `blocklist/domains.txt` |
| `-e <float>` | Entropy threshold | `3.5` |
| `-t <int>` | Beacon threshold (queries/60s) | `10` |
| `-v` | Verbose mode | off |

---

## Demo (No Root Needed)

```bash
cd tests
g++ -std=c++17 -I../include demo_simulate.cpp \
    ../src/detector.cpp ../src/logger.cpp \
    ../src/utils.cpp ../src/blocklist.cpp \
    -lm -o demo && ./demo
```

---

## Run Unit Tests

```bash
cd tests
g++ -std=c++17 -I../include test_detector.cpp \
    ../src/detector.cpp ../src/utils.cpp \
    -lm -o test_detector && ./test_detector
```

Expected: **10/10 tests pass**

---

## Sample Output

```
[*] Starting capture on wlan0 ... (Ctrl+C to stop)

[PKT] 2026-05-15T21:10:01  192.168.1.5 -> google.com
[PKT] 2026-05-15T21:10:02  192.168.1.5 -> github.com

[MEDIUM | DNS TUNNELING] Possible tunneling — subdomain: 'a1b2c3d4e5f6g7h8' entropy: 4.52
[HIGH | C2 BEACONING] 11 queries to 'c2server.net' in last 60 seconds
[HIGH | BLOCKLIST HIT] 192.168.1.99 queried malware-test.example.com
```

---

## Project Structure

```
dnswatch/
├── CMakeLists.txt
├── README.md
├── blocklist/domains.txt
├── logs/
├── include/          ← types.h, capture.h, parser.h, detector.h, logger.h, blocklist.h, utils.h
├── src/              ← main.cpp, capture.cpp, parser.cpp, detector.cpp, logger.cpp, blocklist.cpp, utils.cpp
└── tests/            ← test_detector.cpp, demo_simulate.cpp
```

---

## Author

**OmJi Rai** — B.Tech CSE (Cybersecurity), Bennett University  
CEH Certified | [github.com/omji560](https://github.com/omji560) | [linkedin.com/in/omji-rai](https://linkedin.com/in/omji-rai)

---

> For authorized network monitoring only.
