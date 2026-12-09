"""analyzer.py - Traffic analysis engine: statistics, top talkers, anomaly detection."""
import pandas as pd

CFG = {"mod_z": 3.5,            # modified z-score threshold for bandwidth spikes
       "min_ratio": 1.5,        # ...and bandwidth must exceed 1.5x the median
       "scan_ports": 50,        # distinct destination ports per (src,dst) per minute
       "icmp_pkts": 5000}       # ICMP packets from one source per minute

def load(path="data/traffic.csv"):
    df = pd.read_csv(path, parse_dates=["timestamp"])
    df["minute"] = df["timestamp"].dt.floor("min")
    return df

def summary(df):
    secs = (df.timestamp.max() - df.timestamp.min()).total_seconds() + 1
    return {"total_packets": int(df.packets.sum()), "total_bytes": int(df.bytes.sum()),
            "avg_mbps": round(df.bytes.sum() * 8 / secs / 1e6, 2),
            "avg_packet_size": round(df.bytes.sum() / df.packets.sum(), 1),
            "unique_sources": int(df.src_ip.nunique()), "flows": len(df)}

def protocol_distribution(df):
    s = df.groupby("protocol").packets.sum()
    return (s / s.sum() * 100).round(1).sort_values(ascending=False).to_dict()

def top_talkers(df, col="src_ip", n=5):
    g = df.groupby(col).agg(packets=("packets", "sum"), bytes=("bytes", "sum"))
    g["pct"] = (g.bytes / g.bytes.sum() * 100).round(1)
    return g.sort_values("bytes", ascending=False).head(n)

def bandwidth_series(df):
    return (df.groupby("minute").bytes.sum() * 8 / 60 / 1e6).round(2)     # Mbps per minute

def detect(df, cfg=CFG):
    alerts, bw = [], bandwidth_series(df)
    med = bw.median(); mad = (bw - med).abs().median()
    mz = 0.6745 * (bw - med) / mad                                       # modified z-score
    for ts in bw[(mz > cfg["mod_z"]) & (bw > cfg["min_ratio"] * med)].index:
        alerts.append({"time": ts, "type": "Traffic Spike", "severity": "High",
                       "detail": f"{bw[ts]} Mbps (baseline {med:.2f} Mbps, "
                                 f"z={mz[ts]:.1f})"})
    tcp = df[df.protocol == "TCP"]
    scan = tcp.groupby(["minute", "src_ip", "dst_ip"]).dst_port.nunique()
    for (ts, src, dst), n in scan[scan >= cfg["scan_ports"]].items():
        alerts.append({"time": ts, "type": "Port Scan", "severity": "High",
                       "detail": f"{src} probed {n} ports on {dst}"})
    icmp = df[df.protocol == "ICMP"].groupby(["minute", "src_ip"]).packets.sum()
    for (ts, src), n in icmp[icmp >= cfg["icmp_pkts"]].items():
        alerts.append({"time": ts, "type": "ICMP Flood", "severity": "Medium",
                       "detail": f"{src} sent {n} ICMP packets in 1 min"})
    return sorted(alerts, key=lambda a: a["time"])

if __name__ == "__main__":
    df = load()
    print("=== SUMMARY ==="); [print(f"{k:16}: {v}") for k, v in summary(df).items()]
    print("\n=== PROTOCOL DISTRIBUTION (% packets) ===")
    [print(f"{k:6}: {v}%") for k, v in protocol_distribution(df).items()]
    print("\n=== TOP SOURCE IPs ==="); print(top_talkers(df, "src_ip").to_string())
    print("\n=== TOP DESTINATION IPs ==="); print(top_talkers(df, "dst_ip").to_string())
    print("\n=== ALERTS ===")
    for a in detect(df):
        print(f"[{a['time']:%H:%M}] {a['severity']:6} {a['type']:13} {a['detail']}")
