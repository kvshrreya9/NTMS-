"""capture.py - Live packet capture using a raw AF_PACKET socket (Linux, needs root).
Parses Ethernet II -> IPv4 -> TCP/UDP/ICMP and aggregates packets into flow records."""
import socket, struct, time, csv, sys
from collections import defaultdict

PROTO = {1: "ICMP", 6: "TCP", 17: "UDP"}

def parse_packet(raw):
    """Return (src, dst, proto, sport, dport, length) or None for non-IPv4 frames."""
    eth_type = struct.unpack("!H", raw[12:14])[0]
    if eth_type != 0x0800:                       # IPv4 only
        return None
    ihl = (raw[14] & 0x0F) * 4                   # IP header length in bytes
    proto = raw[23]
    total_len = struct.unpack("!H", raw[16:18])[0]
    src, dst = socket.inet_ntoa(raw[26:30]), socket.inet_ntoa(raw[30:34])
    sport = dport = 0
    if proto in (6, 17):                         # TCP / UDP ports
        sport, dport = struct.unpack("!HH", raw[14 + ihl:18 + ihl])
    return src, dst, PROTO.get(proto, "OTHER"), sport, dport, total_len

def capture(iface="lo", seconds=10, out="data/live_flows.csv"):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    s.bind((iface, 0)); s.settimeout(0.5)
    flows = defaultdict(lambda: [0, 0])          # 5-tuple -> [packets, bytes]
    end = time.time() + seconds
    while time.time() < end:
        try:
            raw, addr = s.recvfrom(65535)
        except socket.timeout:
            continue
        if iface == "lo" and addr[2] == socket.PACKET_OUTGOING:
            continue                             # loopback shows every frame twice
        info = parse_packet(raw)
        if info:
            f = flows[info[:5]]; f[0] += 1; f[1] += info[5]
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["src_ip", "dst_ip", "protocol", "src_port", "dst_port",
                    "packets", "bytes"])
        for k, (p, b) in flows.items():
            w.writerow([*k, p, b])
    return flows

if __name__ == "__main__":
    iface = sys.argv[1] if len(sys.argv) > 1 else "lo"
    secs = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    flows = capture(iface, secs)
    total = sum(v[0] for v in flows.values())
    print(f"Captured {total} packets in {len(flows)} flows on {iface}")
    for (src, dst, pr, sp, dp), (p, b) in sorted(flows.items(), key=lambda x: -x[1][1])[:8]:
        print(f"{pr:5} {src}:{sp} -> {dst}:{dp}  pkts={p} bytes={b}")
