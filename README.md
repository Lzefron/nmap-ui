# Nmap UI

A modern web-based GUI for nmap — runs locally as a Python/Flask app and opens in your browser.

![Python](https://img.shields.io/badge/Python-3.8+-blue) ![Flask](https://img.shields.io/badge/Flask-3.0-green) ![nmap](https://img.shields.io/badge/nmap-required-red)

## Features

- **17 scan types** organized by category (Popular → Advanced → Scripts → Evasion → Comprehensive)
- **Info modal** for every scan — full description, exact command, estimated time, use cases, admin requirements
- **Live terminal output** streamed in real time as the scan runs
- **Elapsed timer** + estimated time range on the loading screen
- **Structured results** — Hosts table, Open Ports table, Raw Output tab
- Auto-detects nmap on Windows (`Program Files`) and Linux/macOS

## Requirements

- Python 3.8+
- Flask (`pip install flask`)
- [nmap](https://nmap.org/download.html) installed on your system

## Installation & Usage

### 1. Install nmap

- **Windows**: Download from https://nmap.org/download.html and install
- **Linux**: `sudo apt install nmap` or `sudo dnf install nmap`
- **macOS**: `brew install nmap`

### 2. Install Python dependencies

```bash
pip install flask
```

### 3. Run the app

```bash
python app.py
```

The app automatically opens in your browser at **http://127.0.0.1:5499**

If the browser doesn't open automatically, go to: `http://127.0.0.1:5499`

## Scan Types

| Category | Scans |
|---|---|
| **Popular** | Quick Scan, Ping Scan, Intense Scan, Service Version, OS Detection |
| **Advanced** | SYN Stealth, Full Port Scan, UDP Scan, Vulnerability Scan, Aggressive |
| **Scripts** | Default Scripts, HTTP Enumeration, SMB Enumeration, SSH Audit, DNS Recon |
| **Evasion** | Decoy Scan, Fragmented Packets |
| **Comprehensive** | Slow & Thorough (all ports + UDP + full detection) |

## Legal Notice

Only scan targets you own or have **explicit written permission** to test.
Unauthorized scanning may be illegal in your jurisdiction.
