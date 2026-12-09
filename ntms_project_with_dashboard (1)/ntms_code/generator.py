"""generator.py - Synthetic flow generator (30 min of LAN traffic) with injected anomalies.
Used for repeatable testing because real anomalies cannot be produced on demand."""
import csv, random
from datetime import datetime, timedelta

random.seed(42)
START = datetime(2026, 10, 24, 10, 0, 0)
DURATION = 30 * 60                                   # seconds
CLIENTS = {"192.168.1.10": 30, "192.168.1.15": 22, "192.168.1.8": 18,
           "192.168.1.22": 12, "192.168.1.3": 10, "192.168.1.30": 8}
SERVERS = {"8.8.8.8": 26, "172.217.16.14": 20, "192.168.1.20": 14,
           "104.16.248.249": 10, "203.0.113.5": 8}
TCP_PORTS = [(443, 55), (80, 20), (22, 8), (3306, 5), (8080, 12)]
UDP_PORTS = [(53, 70), (123, 10), (443, 20)]

def pick(weighted):
    items, w = zip(*weighted.items()) if isinstance(weighted, dict) else zip(*weighted)
    return random.choices(items, weights=w)[0]

def normal_flow(t):
    proto = random.choices(["TCP", "UDP", "ICMP", "OTHER"], weights=[65, 20, 10, 5])[0]
    src, dst = pick(CLIENTS), pick(SERVERS)
    if proto == "TCP":
        return [t, src, dst, proto, random.randint(1024, 65535), pick(TCP_PORTS),
                (n := random.randint(5, 120)), n * random.randint(300, 1100)]
    if proto == "UDP":
        return [t, src, dst, proto, random.randint(1024, 65535), pick(UDP_PORTS),
                (n := random.randint(5, 90)), n * random.randint(100, 1200)]
    n = random.randint(1, 10)
    return [t, src, dst, proto, 0, 0, n, n * (84 if proto == "ICMP" else 60)]

def generate(path="data/traffic.csv"):
    rows = []
    for s in range(DURATION):
        t = (START + timedelta(seconds=s)).strftime("%Y-%m-%d %H:%M:%S")
        for _ in range(random.randint(6, 10)):
            rows.append(normal_flow(t))
        if 720 <= s < 840:        # A1: bulk transfer (traffic spike)
            for _ in range(3):
                n = random.randint(800, 1200)
                rows.append([t, "192.168.1.10", "203.0.113.5", "TCP",
                             random.randint(1024, 65535), 443, n, n * 1400])
        if 1200 <= s < 1210:      # A2: TCP port scan
            for k in range(20):
                port = (s - 1200) * 20 + k + 1
                rows.append([t, "192.168.1.15", "192.168.1.20", "TCP",
                             random.randint(1024, 65535), port, 1, 60])
        if 1500 <= s < 1560:      # A3: ICMP flood
            for _ in range(50):
                rows.append([t, "192.168.1.22", "192.168.1.1", "ICMP", 0, 0, 20, 20 * 84])
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "src_ip", "dst_ip", "protocol", "src_port",
                    "dst_port", "packets", "bytes"])
        w.writerows(rows)
    return len(rows)

if __name__ == "__main__":
    print(f"Generated {generate()} flow records -> data/traffic.csv")
