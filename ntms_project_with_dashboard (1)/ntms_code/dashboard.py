"""dashboard.py - Renders the monitoring dashboard and anomaly-evidence charts from analyzer output."""
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, matplotlib.dates as mdates
import analyzer

df = analyzer.load(); S = analyzer.summary(df); bw = analyzer.bandwidth_series(df)
proto = analyzer.protocol_distribution(df); alerts = analyzer.detect(df)
BG, CARD, TXT, MUTE = "#0b1220", "#141f35", "#e8eefc", "#8fa3c7"
PC = {"TCP": "#3b82f6", "UDP": "#22c55e", "ICMP": "#f59e0b", "OTHER": "#a78bfa"}
plt.rcParams.update({"font.family": "DejaVu Sans", "text.color": TXT, "axes.labelcolor": MUTE, "xtick.color": MUTE, "ytick.color": MUTE})

def card(ax, title, value, sub, color):
    ax.set_facecolor(CARD); ax.set_xticks([]); ax.set_yticks([]); [s.set_visible(False) for s in ax.spines.values()]
    ax.text(0.06, 0.78, title.upper(), fontsize=8, color=MUTE, transform=ax.transAxes)
    ax.text(0.06, 0.38, value, fontsize=19, weight="bold", color=TXT, transform=ax.transAxes)
    ax.text(0.06, 0.10, sub, fontsize=8, color=color, transform=ax.transAxes)

fig = plt.figure(figsize=(14, 8.2), facecolor=BG)
gs = fig.add_gridspec(2, 12, left=0.03, right=0.97, top=0.88, bottom=0.36, hspace=0.3, wspace=1.2, height_ratios=[0.5, 1.6])
gs2 = fig.add_gridspec(1, 2, left=0.115, right=0.97, top=0.28, bottom=0.05, wspace=0.42)
fig.text(0.03, 0.94, "NETWORK TRAFFIC MONITORING SYSTEM", fontsize=15, weight="bold", color=TXT)
fig.text(0.97, 0.94, f"● Live (replay)   24 Oct 2026 | {df.timestamp.min():%H:%M}–{df.timestamp.max():%H:%M}", fontsize=9, color="#22c55e", ha="right")
kp = [("Total packets", f"{S['total_packets']/1e6:.2f} M", f"{S['flows']:,} flow records", "#3b82f6"),
      ("Data transferred", f"{S['total_bytes']/1e9:.2f} GB", f"avg packet {S['avg_packet_size']:.0f} B", "#22c55e"),
      ("Active sources", f"{S['unique_sources']}", "unique source IPs", "#a78bfa"),
      ("Avg bandwidth", f"{S['avg_mbps']} Mbps", f"peak {bw.max()} Mbps", "#f59e0b")]
for i, k in enumerate(kp): card(fig.add_subplot(gs[0, i*3:(i+1)*3]), *k)

ax = fig.add_subplot(gs[1, :6]); ax.set_facecolor(CARD)
ax.plot(bw.index, bw.values, color="#3b82f6", lw=2); ax.fill_between(bw.index, bw.values, color="#3b82f6", alpha=0.2)
for a in alerts: ax.axvline(a["time"], color={"High": "#ef4444", "Medium": "#f59e0b"}[a["severity"]], ls="--", lw=1, alpha=0.8)
ax.set_title("Traffic over time (Mbps per minute)", loc="left", fontsize=10, color=TXT); ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M")); ax.grid(color="#22304d", lw=0.6)
[s.set_visible(False) for s in ax.spines.values()]

ax = fig.add_subplot(gs[1, 6:8]); ax.set_facecolor(BG)
ax.pie(proto.values(), colors=[PC[k] for k in proto], startangle=90, wedgeprops=dict(width=0.38, edgecolor=BG))
ax.set_title("Protocol distribution", fontsize=10, color=TXT, loc="center")
ax.legend([f"{k} {v}%" for k, v in proto.items()], loc="upper center", bbox_to_anchor=(0.5, 0.02), ncol=2, frameon=False, fontsize=7.5, labelcolor=TXT)

ax = fig.add_subplot(gs[1, 8:]); ax.set_facecolor(CARD); ax.set_xticks([]); ax.set_yticks([]); [s.set_visible(False) for s in ax.spines.values()]
ax.set_title("Recent alerts", loc="left", fontsize=10, color=TXT)
for i, a in enumerate(alerts[::-1][:4]):
    y = 0.86 - i * 0.24; c = {"High": "#ef4444", "Medium": "#f59e0b"}[a["severity"]]
    ax.text(0.04, y, "●", color=c, fontsize=12, transform=ax.transAxes, va="center")
    ax.text(0.11, y + 0.05, f"{a['type']}  ({a['severity']})", fontsize=8.5, weight="bold", transform=ax.transAxes, va="center")
    ax.text(0.11, y - 0.06, a["detail"][:46], fontsize=7, color=MUTE, transform=ax.transAxes, va="center")
    ax.text(0.97, y + 0.05, f"{a['time']:%H:%M}", fontsize=8, color=MUTE, transform=ax.transAxes, ha="right", va="center")

for k, (col, ttl, c) in enumerate([("src_ip", "Top source IPs (% of bytes)", "#3b82f6"), ("dst_ip", "Top destination IPs (% of bytes)", "#22c55e")]):
    ax = fig.add_subplot(gs2[0, k]); ax.set_facecolor(CARD); t = analyzer.top_talkers(df, col)[::-1]
    ax.barh(t.index, t.pct, color=c, height=0.55)
    for y, (p, b) in enumerate(zip(t.pct, t.bytes)): ax.text(p + 0.8, y, f"{p}%  ({b/1e6:,.0f} MB)", va="center", fontsize=8, color=TXT)
    ax.set_xlim(0, t.pct.max() * 1.55); ax.set_title(ttl, loc="left", fontsize=10, color=TXT); ax.tick_params(axis="y", labelsize=8.5, colors=TXT); ax.set_xticks([])
    [s.set_visible(False) for s in ax.spines.values()]
fig.savefig("figs/fig_dashboard.png", dpi=150, facecolor=BG); plt.close(fig)

# ---------- anomaly evidence (light theme) ----------
plt.rcParams.update({"text.color": "black", "axes.labelcolor": "black", "xtick.color": "black", "ytick.color": "black"})
fig, axs = plt.subplots(3, 1, figsize=(9, 8.2), sharex=True)
axs[0].plot(bw.index, bw.values, color="#2563c9", lw=2, marker="o", ms=3); axs[0].axhline(bw.median() * 1.5, color="#d33a3a", ls="--", lw=1.2, label=f"1.5 × median = {bw.median()*1.5:.1f} Mbps")
axs[0].set_ylabel("Mbps"); axs[0].set_title("(a) Bandwidth per minute – traffic spike at 10:12–10:13", fontsize=10, loc="left"); axs[0].legend(fontsize=8)
sc = df[df.protocol == "TCP"].groupby(["minute", "src_ip"]).dst_port.nunique().unstack(fill_value=0)
for ip in sc.columns: axs[1].plot(sc.index, sc[ip], lw=1.4, label=ip, color="#d33a3a" if ip == "192.168.1.15" else "#9aa4b2")
axs[1].axhline(50, color="#d33a3a", ls="--", lw=1.2); axs[1].text(sc.index[1], 56, "threshold = 50 ports", color="#d33a3a", fontsize=8)
axs[1].set_ylabel("distinct dst ports"); axs[1].set_title("(b) Distinct TCP destination ports per source per minute – port scan at 10:20", fontsize=10, loc="left"); axs[1].legend(fontsize=7, ncol=3, loc="upper left")
ic = df[df.protocol == "ICMP"].groupby(["minute", "src_ip"]).packets.sum().unstack(fill_value=0)
for ip in ic.columns: axs[2].plot(ic.index, ic[ip], lw=1.4, label=ip, color="#e8871e" if ip == "192.168.1.22" else "#9aa4b2")
axs[2].axhline(5000, color="#d33a3a", ls="--", lw=1.2); axs[2].set_ylabel("ICMP packets"); axs[2].set_title("(c) ICMP packets per source per minute – flood at 10:25", fontsize=10, loc="left"); axs[2].legend(fontsize=7, ncol=3, loc="upper left")
axs[2].xaxis.set_major_formatter(mdates.DateFormatter("%H:%M")); axs[2].set_xlabel("Time")
for a in axs: a.grid(alpha=0.3)
fig.tight_layout(); fig.savefig("figs/fig_anomalies.png", dpi=150); print("saved")
