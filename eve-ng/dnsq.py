import socket, sys, random, struct
name, server = sys.argv[1], sys.argv[2]
q = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
for l in name.split("."):
    q += bytes([len(l)]) + l.encode()
q += b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(q, (server, 53))
try:
    r, _ = s.recvfrom(512)
    print(name[:50], "rcode", r[3] & 15, "reponses", struct.unpack(">H", r[6:8])[0])
except Exception:
    print(name[:50], "timeout")
