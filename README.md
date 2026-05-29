# GhostNet

Windows Network Privacy Dashboard – MAC spoofing, DNS encryption (DoH/DoT), Tor bridge support, application firewall, exfiltration detection, and connection intelligence.

## Features

- **Identity Spoofing** – Randomise MAC address (registry‑based, survives reboots).  
- **DNS Privacy** – Switch between 6 public DNS providers or enable DNS‑over‑HTTPS/TLS system‑wide.  
- **VPN Integration** – Connect/disconnect Windows VPN profiles, auto‑detect WireGuard, OpenVPN, ProtonVPN adapters.  
- **Tor Anonymity** – Download and run Tor Expert Bundle, fetch Obfs4 bridges, enable system‑wide SOCKS5 proxy, rotate circuits.  
- **Hardened Browser** – Launch Chrome/Edge/Brave with randomised user‑agent, temporary profile, and anti‑fingerprinting flags.  
- **System Hardening** – One‑click disable of Windows telemetry, Cortana, activity history (with backup/restore).  
- **Application Firewall** – Block or restore network access for any running process (Windows Filtering Platform).  
- **Connection Intelligence** – Classify remote IPs (Safe / LAN / CDN / Tracker / Telemetry / Suspicious / Malware C2).  
- **Exfiltration Detection** – Monitor per‑process outbound traffic; alert when threshold (MB/5min) is exceeded.  
- **Exposed Ports** – Scan for services listening on 0.0.0.0, identify high‑risk ports.  
- **Privacy Score** – Live 0‑100 score based on active protections (MAC, DNS, VPN, Tor, kill‑switch, etc.).  
- **Session Control** – One‑click “Ghost Session” (MAC spoof + DNS reset + identity wipe on exit).

## Requirements

- Windows 10 / 11 (64‑bit)  
- Administrator privileges (required for MAC spoofing, DNS encryption, firewall rules, telemetry hardening, Tor bridge writing).  
- Python 3.9+ and packages: `psutil`, `requests`, `pysocks`

Install dependencies:

```bash
pip install psutil requests pysocks
```

## Installation

Clone the repository and run as Administrator:

```bash
git clone https://github.com/yourusername/ghostnet.git
cd ghostnet
pip install -r requirements.txt   # or install manually
python ghost_net_windows.py
```

To build a standalone executable:

```bash
pyinstaller --onefile --windowed ghost_net_windows.py
```

## Usage

1. **Run as Administrator** – otherwise only monitoring features work.  
2. Select your network adapter from the top‑right combobox.  
3. Click **Start Ghost Session** to randomise MAC address.  
4. Use the left sidebar cards and tabs to enable additional protections:  
   - **DNS Encryption** – enable DoH/DoT.  
   - **Tor tab** – download Tor, fetch bridges, start Tor, enable system proxy.  
   - **App Firewall tab** – block suspicious processes.  
   - **Exfiltration Monitor** – set threshold and watch for data leaks.  
5. End session to restore original MAC, reset DNS, and wipe session data.

All changes are reversible. Telemetry hardening includes an automatic registry backup.

## Disclaimer

GhostNet is intended for legitimate privacy protection, security research, and bypassing unjust censorship. Do not use for illegal activities. The user assumes all responsibility.

## License

MIT License. See `LICENSE` file.
