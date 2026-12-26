"""The program under the real web server, for the tests that have to see what requests really look like when they arrive (not a test file itself).

`Up` starts uvicorn the way `vmos serve` starts it (its own defaults, among them how it takes a visitor's address from a forwarded-for header when the request comes from the server's own
loopback address), in a thread, listening on exactly the addresses asked for. The other helpers talk to it over real connections."""
import http.client
import ipaddress
import json
import select
import socket
import threading
import time


def own_address():
    """An address of this computer that is not its loopback one, or None."""
    for far in ("192.0.2.1", "10.255.255.255", "8.8.8.8"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((far, 9))                                                       # (nothing is sent: this only asks which address would be used)
            a = s.getsockname()[0]
            if not ipaddress.ip_address(a).is_loopback:
                return a
        except OSError:
            pass
        finally:
            s.close()
    return None


class Up:
    """with Up(app, "127.0.0.1", ...) as s: the program listens on exactly those addresses and on no other, each on a free port: s.port[address]."""

    def __init__(self, app, *hosts, cert=None, keyfile=None):
        import uvicorn
        self.socks, self.port = [], {}
        for host in hosts or ("127.0.0.1",):
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, 0))
            self.socks.append(s)
            self.port[host] = s.getsockname()[1]
        kw = dict(ssl_certfile=str(cert), ssl_keyfile=str(keyfile)) if cert else {}
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="off", ws_per_message_deflate=False, **kw))
        self.t = threading.Thread(target=self.server.run, kwargs={"sockets": self.socks}, daemon=True)

    def __enter__(self):
        self.t.start()
        for _ in range(400):
            if self.server.started:
                return self
            time.sleep(0.025)
        raise RuntimeError("the web server did not start")

    def __exit__(self, *a):
        self.server.should_exit = True
        self.t.join(15)
        for s in self.socks:
            s.close()


def send(host, port, path, body, headers=None, method="POST"):
    """One request with a JSON body. (status, the answer as a dict, the answer's headers in lower case)"""
    c = http.client.HTTPConnection(host, port, timeout=30)
    try:
        c.request(method, path, json.dumps(body).encode(), {"Content-Type": "application/json", "X-VMOS": "1", **(headers or {})})
        r = c.getresponse()
        raw = r.read()
        return r.status, (json.loads(raw) if raw[:1] == b"{" else {}), {k.lower(): v for k, v in r.getheaders()}
    finally:
        c.close()


def pour(port, path, megabytes, headers=None, host="127.0.0.1"):
    """Offers `megabytes` to a door with no stated length, a quarter of a megabyte at a time, and stops as soon as the server answers. (bytes it got rid of, status)
    What it got rid of includes what the two ends' network buffers hold, so it is an upper bound on what the server took in, and a loose one."""
    s = socket.create_connection((host, port), timeout=30)
    head = "".join(f"{k}: {v}\r\n" for k, v in {"X-VMOS": "1", "Content-Type": "application/json", **(headers or {})}.items())
    s.sendall(f"POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\n{head}Transfer-Encoding: chunked\r\n\r\n".encode())
    piece = b" " * (256 << 10)
    frame = b"%x\r\n" % len(piece) + piece + b"\r\n"
    took, left, answer, end = 0, b"", b"", time.time() + 60
    s.setblocking(False)
    try:
        while time.time() < end and took < megabytes << 20:
            r, w, _ = select.select([s], [s], [], 2)
            if r:
                try:
                    answer = s.recv(65536)
                except OSError:
                    pass
                break
            if w:
                left = left or frame
                try:
                    n = s.send(left)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    break                                                              # the server closed the connection under it
                took, left = took + n, left[n:]
        if not answer:
            s.setblocking(True)
            s.settimeout(10)
            try:
                answer = s.recv(65536)
            except OSError:
                answer = b""
    finally:
        s.close()
    return took, (int(answer.split()[1]) if answer.startswith(b"HTTP/") else 0)


def announce(port, path, length, headers=None, host="127.0.0.1"):
    """Says that `length` bytes are coming to a door and sends none of them. (status, the answer's text) of what the server says to that alone."""
    s = socket.create_connection((host, port), timeout=15)
    try:
        head = "".join(f"{k}: {v}\r\n" for k, v in {"X-VMOS": "1", "Content-Type": "application/json", **(headers or {})}.items())
        s.sendall(f"POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\n{head}Content-Length: {length}\r\n\r\n".encode())
        got = b""
        s.settimeout(5)
        try:
            while b"\r\n\r\n" not in got or not got.rstrip().endswith(b"}"):
                piece = s.recv(65536)
                if not piece:
                    break
                got += piece
        except socket.timeout:
            pass
        return (int(got.split()[1]) if got.startswith(b"HTTP/") else 0), got.decode("latin-1")
    finally:
        s.close()
