# CSC-332 P6 — Routing and Forwarding Simulator ("Mini Internet")
**Group 1 (Section B):** Azeen Isha (F2024-0422) & Khadija (F2024-0582)  
**Instructor:** Uzair Naqvi — Fall 2026, BNU SCIT

## Features
- 8-router, 12-link configurable topology over UDP sockets (`config_local.json` & `config_multisubnet.json`).
- **Link-State:** LSA flooding + Dijkstra shortest-path routing.
- **Distance-Vector:** Bellman-Ford with Poisoned Reverse + `--no-poisoned-reverse` flag for Count-to-Infinity demonstration.
- **Forwarding:** CIDR Longest-Prefix Match, TTL decrement, SHA-256 checksum validation, and ICMP-like error reporting.
- **Security & Reliability:** HMAC-SHA256 packet authentication, per-peer rate limiting, safe malformed/oversized input rejection, UDP ACK/retry loss recovery, and TCP status queries.
- **Extension 1:** Live visual topology dashboard (`dashboard.py`) using Python's built-in `http.server`.
- **Extension 2:** Automated 3x Link-State vs Distance-Vector & scalability evaluator (`evaluate.py`) outputting CSVs and Matplotlib plots.

## Setup (Clean Machine)
```bash
pip install -r requirements.txt
python -m unittest discover -s tests -v