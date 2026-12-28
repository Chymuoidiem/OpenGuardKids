"""Host: minimal CONNECT proxy for the lab test. Accepts only the lab VM and only the one harmless test site; stops after N s."""
import socket, sys, threading, time
HOST, PORT, SITE, SECS = "192.168.2.216", 8443, sys.argv[1], int(sys.argv[2])
def pipe(a, b):
    try:
        while d := a.recv(65536): b.sendall(d)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def serve(c, peer):
    head = c.recv(4096).split(b"\r\n")[0].decode("latin1"); print(time.strftime("%H:%M:%S"), peer[0], head, flush=True)
    if peer[0] != "192.168.2.45" or head.split()[:2] != ["CONNECT", SITE + ":443"]: c.close(); return
    u = socket.create_connection((SITE, 443), 8); c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
    threading.Thread(target=pipe, args=(u, c), daemon=True).start(); pipe(c, u)
s = socket.create_server((HOST, PORT)); s.settimeout(1); end = time.time() + SECS; print("proxy up", flush=True)
while time.time() < end:
    try: c, p = s.accept()
    except TimeoutError: continue
    threading.Thread(target=serve, args=(c, p), daemon=True).start()
