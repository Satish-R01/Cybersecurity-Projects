"""Small lab app with a "fetch this URL" feature that can be abused for SSRF.
Listens on 127.0.0.1 only.

It never makes a real network request. The "internal" things (admin panel,
cloud metadata, /etc/passwd, open ports) are pretend answers made by the
function fake_fetch(), so nothing leaves your machine.

  /fetch   no checks at all
  /fetch2  weak blocklist (looks for the words localhost, 127.0.0.1 ...)
  /fetch3  checks the real IP after resolving the host, so it is the fixed one
"""
import ipaddress
import socket
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

# pretend DNS records
FAKE_DNS = {
    "localhost": "127.0.0.1",
    "localtest.me": "127.0.0.1",
    "metadata.google.internal": "169.254.169.254",
}

PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "labuser:x:1000:1000::/home/labuser:/bin/bash\n")

AWS_META = "ami-id\nhostname\ninstance-id\niam/\nlocal-ipv4\n"
AWS_CREDS = ('{"Code": "Success", "AccessKeyId": "ASIALABEXAMPLE12345", '
             '"SecretAccessKey": "labSecretKeyNotReal", "Token": "labtoken"}')

# weak blocklist used by /fetch2, it is case sensitive on purpose
BLOCKLIST = ("localhost", "127.0.0.1", "169.254.169.254", "file://")


def resolve(host):
    """Turn a host name or a weird IP form into a dotted IP, or None."""
    host = host.strip("[]").lower()
    if host in FAKE_DNS:
        host = FAKE_DNS[host]
    if host == "::1":
        return "127.0.0.1"
    try:
        # inet_aton also understands 127.1, 2130706433, 0x7f000001, 0177.0.0.1
        return socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        return None


def fake_fetch(url):
    """Pretend to fetch a URL. Returns (status, text)."""
    u = urlparse(url)
    scheme = u.scheme.lower()
    if scheme == "file":
        if u.path == "/etc/passwd":
            return 200, PASSWD
        return 404, "No such file"
    if scheme not in ("http", "https"):
        return 400, "Unsupported scheme"
    ip = resolve(u.hostname or "")
    if ip is None:
        return 502, "Error: could not resolve host"
    port = u.port or 80
    if ip.startswith("127.") or ip == "0.0.0.0":
        if port == 22:
            return 200, "SSH-2.0-OpenSSH_8.9p1 Ubuntu"
        if port != 80:
            return 502, "Error: connection refused (%s:%d)" % (ip, port)
        if u.path.startswith("/admin"):
            return 200, "<h1>Internal Admin Panel</h1><p>users: admin, labuser</p>"
        return 200, "<h1>Internal service</h1>"
    if ip == "169.254.169.254":
        if (u.hostname or "").lower() == "metadata.google.internal":
            return 403, "Missing header Metadata-Flavor: Google"
        if u.path.rstrip("/") == "/latest/meta-data":
            return 200, AWS_META
        if u.path.endswith("/security-credentials/lab-role"):
            return 200, AWS_CREDS
        return 404, "Not found"
    if ip.startswith("10.") or ip.startswith("192.168."):
        return 502, "Error: connection timed out (%s)" % ip
    return 200, "<html><body>Example page from the outside</body></html>"


def is_private(url):
    """The check a fixed app should do: resolve first, then look at the IP."""
    u = urlparse(url)
    if u.scheme.lower() not in ("http", "https"):
        return True
    ip = resolve(u.hostname or "")
    if ip is None:
        return True
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, text):
        data = text.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            return self.reply(200, "<h1>Lab Preview</h1><p>Try /fetch?url=http://example.com</p>")
        if u.path not in ("/fetch", "/fetch2", "/fetch3"):
            return self.reply(404, "Not found")
        url = q.get("url", [""])[0]
        if not url:
            return self.reply(400, "Missing url parameter")
        if u.path == "/fetch2" and any(b in url for b in BLOCKLIST):
            return self.reply(403, "Blocked: that address is not allowed")
        if u.path == "/fetch3" and is_private(url):
            return self.reply(403, "Blocked: internal addresses are not allowed")
        status, text = fake_fetch(url)
        self.reply(200 if status == 200 else 502, "Fetched content:\n" + text)


def make_server(port=8000):
    return HTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    print("Lab app on http://127.0.0.1:%d" % port)
    make_server(port).serve_forever()
