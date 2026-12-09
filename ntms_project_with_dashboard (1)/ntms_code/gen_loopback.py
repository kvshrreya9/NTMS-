import socket, threading, time, subprocess
def tcp_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 8080)); s.listen(5)
    for _ in range(3):
        c, _ = s.accept(); c.recv(1024); c.sendall(b"x" * 20000); c.close()
threading.Thread(target=tcp_server, daemon=True).start(); time.sleep(0.5)
for _ in range(3):
    c = socket.socket(); c.connect(("127.0.0.1", 8080)); c.sendall(b"GET / HTTP/1.0\r\n\r\n")
    while c.recv(4096): pass
    c.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(20): u.sendto(b"dns-like-query", ("127.0.0.1", 5353))
import struct
def csum(d):
    s = sum(struct.unpack("!%dH" % (len(d)//2), d)); s = (s >> 16) + (s & 0xffff); return ~(s + (s >> 16)) & 0xffff
r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
for seq in range(5):
    h = struct.pack("!BBHHH", 8, 0, 0, 1, seq) + b"x" * 56
    r.sendto(struct.pack("!BBHHH", 8, 0, csum(h), 1, seq) + b"x" * 56, ("127.0.0.1", 0)); time.sleep(0.1)
