"""tests.py - Functional tests for the analysis engine and REST API."""
import time, pandas as pd
import analyzer, api

df = analyzer.load()
print("--- Detection tests ---")
alerts = analyzer.detect(df)
print("Anomaly dataset  ->", [a["type"] for a in alerts])

# Remove the three injected anomalies to obtain a clean (attack-free) dataset
spike = (df.src_ip == "192.168.1.10") & (df.dst_ip == "203.0.113.5") & (df.packets >= 800)
scan = ((df.src_ip == "192.168.1.15") & (df.protocol == "TCP")
        & (df.packets == 1) & (df.bytes == 60))
flood = (df.src_ip == "192.168.1.22") & (df.dst_ip == "192.168.1.1")
clean = df[~(spike | scan | flood)]
found = [a["type"] for a in analyzer.detect(clean)]
print("Clean dataset    ->", found or "no alerts (0 false positives)")

# Boundary test around the threshold of 50 distinct ports
for n in (30, 49, 50, 200):
    sub = df[scan & (df.dst_port <= n)]
    found = any(a["type"] == "Port Scan" for a in analyzer.detect(sub))
    print(f"Scan of {sub.dst_port.nunique():3} ports (threshold 50) -> "
          f"{'DETECTED' if found else 'not detected'}")

t0 = time.perf_counter()
analyzer.detect(df); analyzer.top_talkers(df); analyzer.protocol_distribution(df)
ms = (time.perf_counter() - t0) * 1000
print(f"\nFull analysis of {len(df)} flow records ({int(df.packets.sum())} packets): "
      f"{ms:.0f} ms")

print("\n--- REST API tests ---")
c = api.app.test_client()
for url in ["/api/health", "/api/summary", "/api/protocols", "/api/top-talkers?by=src&n=3",
            "/api/top-talkers?by=dst&n=2", "/api/alerts?severity=High",
            "/api/top-talkers?by=mac", "/api/top-talkers?n=99", "/api/unknown"]:
    r = c.get(url)
    body = r.get_data(as_text=True).replace("\n", "")
    print(f"GET {url:30} -> {r.status_code}  {body[:48]}")
