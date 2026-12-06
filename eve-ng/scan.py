import socket, sys, threading
ip = sys.argv[1]
first, last = int(sys.argv[2]), int(sys.argv[3])
def probe(p):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        s.connect((ip, p))
    except Exception:
        pass
    finally:
        s.close()
ts = []
for p in range(first, last + 1):
    t = threading.Thread(target=probe, args=(p,))
    t.start()
    ts.append(t)
    if len(ts) >= 50:
        for x in ts:
            x.join()
        ts = []
for x in ts:
    x.join()
print("scan termine", ip, first, last)
