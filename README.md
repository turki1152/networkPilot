# Network Pilot

Network Pilot is a simple network toolkit written in Python. It gives you a friendly menu for common local network tasks like Nmap scans, Wireshark capture, ARP table viewing, and traceroute.

Use this tool only on networks and systems you own or have permission to test.

## Features

- Detects your current network and interface
- Runs Nmap scan profiles:
  - quick scan
  - ping discovery
  - service detection
  - OS detection
  - vuln scripts
  - UDP scan
  - full TCP scan
- Opens Wireshark on the detected interface when possible
- Shows the local ARP table
- Runs Windows `tracert` or Linux `traceroute`
- Saves Nmap results to `scan-results`

## Requirements

- Windows or Linux
- Python 3.10 or newer
- Nmap installed and available in PATH
- Wireshark installed if you want to use the Wireshark option
- `traceroute` installed on Linux if you want to use the Tracert option

Download:

- Nmap: https://nmap.org/download.html
- Wireshark: https://www.wireshark.org/download.html

## Run

Open PowerShell in this folder and run:

```powershell
python .\NetworkPilot.py
```

On Linux, run:

```bash
chmod +x Networkpilot
./Networkpilot
```

To run it by typing `Networkpilot` from anywhere, move the launcher to a folder in your PATH:

```bash
sudo cp Networkpilot /usr/local/bin/Networkpilot
sudo cp NetworkPilot.py /usr/local/bin/NetworkPilot.py
Networkpilot
```

## Menu

```text
1. Nmap      - Scan your network for live hosts, open ports, and services.
2. Wireshark - Open packet capture tool to watch network traffic live.
3. ARP Table - Show devices your computer recently saw on the local network.
4. Tracert   - Show the network hops from you to a host or IP.
```

## Notes

- Network Pilot asks whether to save Nmap scan results.
- Saved Nmap scan results go in `scan-results`.
- `scan-results` is ignored by Git so private IPs and scan data are not uploaded.
- Some Nmap scan modes may require running PowerShell as Administrator.

## Legal

Only scan systems and networks where you have explicit permission. Unauthorized scanning may be illegal.
