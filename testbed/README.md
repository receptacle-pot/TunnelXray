# TunnelXray strongSwan / Docker IPsec Testbed

Reproducible laboratory environment for generating genuine IPsec VPN packet captures (`.pcap`) for **SIH26160**.

## Prerequisites
- Docker & Docker Compose v2

## Quick Start
1. Create a shared secret file (`ipsec.secrets`) locally (do **not** commit secrets):
   ```bash
   echo '172.30.0.10 172.30.0.20 : PSK "ReplaceWithLabSecret"' > strongswan/ipsec.secrets
   ```
   Mount it into both containers in `docker-compose.yml` if running live negotiation.
2. Start both gateways:
   ```bash
   docker compose up -d
   ```
3. Capture IKEv2 (UDP 500/4500) and ESP (IP protocol 50) traffic on Gateway A:
   ```bash
   docker exec tunnelxray-gw-a tcpdump -i any -w /captures/lab-ipsec-gcm.pcap "port 500 or port 4500 or proto 50 or proto 51"
   ```
4. Generate traffic between `10.10.1.0/24` and `10.10.2.0/24` (`ping`, `iperf3`, HTTP/VoIP simulators).
5. Upload `/captures/lab-ipsec-gcm.pcap` directly into TunnelXray's **Analysis → PCAP Analyzer** or send it to `POST http://127.0.0.1:8000/analyze-pcap`.
