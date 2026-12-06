# SDN Network Telemetry and Traffic Anomaly Detection (CS-3001, Project 27)
Members: Abeela Khan (24K-0965), Manisha (24K-0837). Section BCS-5K.

## Setup
- Ubuntu VM with Mininet, Open vSwitch, Ryu (Python venv `ryuenv`), Prometheus, Grafana, hping3, nmap, iperf3, Wireshark.
- Topology: s1 (core) connected to s2 and s3; h1-h3 on s2, h4-h6 on s3. Subnet 10.0.0.0/24.

## Run
1. `sudo mn -c`
2. `source ~/CN_Project/ryuenv/bin/activate && cd ~/CN_Project && ryu-manager controller_final.py`
3. New terminal: `cd ~/CN_Project && sudo /usr/bin/python3 topo.py`
4. At `mininet>`: `pingall` (expect 0% dropped).
5. Grafana: http://localhost:3000, Prometheus: http://localhost:9090, exporter: :8000

## Files
- controller_final.py: forwarding, stats polling, detection, blocking, event log
- detector.py: EWMA/z-score detector with a 30 pkt/s floor
- entropy.py: destination-port entropy for scans
- flood_logic.py: picks the attacker from flow-counter deltas
- topo.py: Mininet topology
- events.csv, starts.csv: alarm and attack-start logs

## Experiments
- Port scan: h6 -> h1, `nmap -n -Pn -sS -p 1-1000 10.0.0.1`
- SYN flood: h5 -> h1, `hping3 -S -p 80 --faster 10.0.0.1`
- Results: `python3 make_table.py`

## Known limits
- A block lasts 60 s, then the attacker can be blocked again.
- A port scan also trips the rate alarm.
- The detector ignores traffic under 30 pkt/s by design.
- Only senders seen sending SYN/UDP packets can be blocked (fix for a bug where the scan victim was blocked).
