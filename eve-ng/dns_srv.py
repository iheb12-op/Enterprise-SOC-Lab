import socket
def name_of(d):
    i = 12
    L = []
    while d[i] != 0:
        n = d[i]
        L.append(d[i+1:i+1+n].decode(errors="replace"))
        i += n + 1
    return ".".join(L).lower(), i + 1
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 53))
while True:
    d, a = s.recvfrom(512)
    try:
        nm, end = name_of(d)
        q = d[12:end+4]
        if nm.endswith("lab.local"):
            r = d[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + q + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes([192, 168, 20, 20])
        else:
            r = d[:2] + b"\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00" + q
        s.sendto(r, a)
    except Exception:
        pass
