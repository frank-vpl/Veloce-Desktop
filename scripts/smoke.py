"""Exercise the actual shared library over a private loopback HTTP test.

Runs the built executable's --parse path on a sample share link, checks
the bundled Aether core reports its pinned version, and (unless
--parse-only) starts the core with a mixed inbound and verifies a real
HTTP request through the proxy against a loopback target.
"""

import http.client
import http.server
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

exe = str(Path(sys.argv[1]).resolve())


def free():
    """Return a currently free loopback TCP port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Target(http.server.BaseHTTPRequestHandler):
    """Loopback HTTP target that answers every GET with 204."""
    def do_GET(self):
        """Answer 204 so the proxied request is easy to recognize."""
        self.send_response(204)
        self.end_headers()


def get(port, url, headers=None):
    """GET a loopback URL and return (status, body)."""
    headers = headers or {}
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        c.request("GET", url, headers=headers)
        resp = c.getresponse()
        return resp.status, resp.read()
    finally:
        c.close()


with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "demo.txt"
    path.write_text("socks://example.net:1080#Stockholm")
    parsed = subprocess.check_output([exe, "--parse", str(path)], timeout=15)
    if json.loads(parsed.splitlines()[-1])["outbounds"][0]["type"] != "socks":
        raise RuntimeError("parse failed")
print("Parsed a SOCKS link")
# The bundled Aether core (installed by scripts/core.py) must run and
# report the pinned version; it is not started here (that needs a
# network scan), only its CLI surface is checked.
aether = Path(exe).resolve().parents[2] / "resources" / "aether"
if aether.is_file():
    version = subprocess.check_output([str(aether), "--version"], timeout=15)
    if b"2.5.0" not in version:
        raise RuntimeError(f"Unexpected Aether version: {version!r}")
    print("Verified bundled Aether core", version.decode().strip())
if "--parse-only" in sys.argv:
    sys.exit()
with http.server.HTTPServer(("127.0.0.1", 0), Target) as httpd:
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = free()
    api = free()
    cfg = {
        "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [{"type": "direct", "tag": "test"}],
        "route": {"final": "test"},
        "experimental": {
            "clash_api": {
                "secret": "local-test",
                "external_controller": f"127.0.0.1:{api}",
            }
        },
    }
    p = subprocess.Popen([exe, "--srun"], stdin=subprocess.PIPE)
    try:
        p.stdin.write(json.dumps(cfg).encode())
        p.stdin.close()
        for i in range(60):
            if p.poll() is not None:
                raise RuntimeError("Core exited during startup")
            try:
                status, data = get(
                    api, "/connections", {"Authorization": "Bearer local-test"}
                )
                if status == 200:
                    break
            except OSError:
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError("Controller timeout")
        if not {"downloadTotal", "uploadTotal"} <= set(json.loads(data)):
            raise RuntimeError("Stats schema mismatch")
        if get(port, f"http://127.0.0.1:{httpd.server_port}/")[0] != 204:
            raise RuntimeError("Proxy failed")
        print("Verified controller and loopback HTTP 204 through mixed proxy")
    finally:
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=10)
        httpd.shutdown()
