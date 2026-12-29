import json, os, subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ.get("TOOLS_KEY", "")
BASE = os.environ.get("TOOLS_DIR", "/opt/tools")
TOOLS = {
    "headercheck": "headercheck.py", "dnslookup": "dnslookup.py", "cidr": "cidr.py",
    "hashcheck": "hashcheck.py", "passcheck": "passcheck.py", "passgen": "passgen.py",
    "decode": "decode.py", "ioc": "ioc.py", "logcheck": "logcheck.py", "mailauth": "mailauth.py",
    "cve": "cve.py", "certinfo": "certinfo.py", "twarchive": "twarchive.py", "secretscan": "secretscan.py",
    "fimcheck": "fimcheck.py", "ruleeval": "ruleeval.py", "pcapsum": "pcapsum.py", "metacheck": "metacheck.py",
    "depcheck": "depcheck.py", "confaudit": "confaudit.py", "aicheck": "aicheck.py", "unshorten": "unshorten.py",
    "phishcheck": "phishcheck.py", "netlab": "netlab.py", "logshare": "logshare.py", "sweep": "sweep.py",
}


def ensure(name):
    d = os.path.join(BASE, name)
    if not os.path.isdir(d):
        os.makedirs(BASE, exist_ok=True)
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/id-er2/%s.git" % name, d],
            check=False, timeout=180,
        )
    return os.path.join(d, TOOLS[name])


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self._send(200, {"ok": True, "tools": sorted(TOOLS)})

    def do_POST(self):
        if self.path != "/run":
            return self._send(404, {"ok": False, "error": "not found"})
        if KEY and self.headers.get("x-tools-key") != KEY:
            return self._send(401, {"ok": False, "error": "unauthorized"})
        n = int(self.headers.get("content-length", "0") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._send(400, {"ok": False, "error": "bad json"})
        tool = str(body.get("tool", ""))
        args = [str(a) for a in (body.get("args") or [])]
        if body.get("arg"):
            args = [str(body["arg"])] + args
        if tool not in TOOLS:
            return self._send(400, {"ok": False, "error": "unknown tool", "tools": sorted(TOOLS)})
        script = ensure(tool)
        cmd = ["python3", script] + args
        if body.get("json", True):
            cmd.append("--json")
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=150)
            out = (p.stdout or "").strip()
            try:
                data = json.loads(out)
            except Exception:
                data = {"raw": out[:4000]}
            return self._send(200, {
                "ok": p.returncode == 0, "tool": tool, "code": p.returncode,
                "result": data, "stderr": (p.stderr or "").strip()[:600],
            })
        except subprocess.TimeoutExpired:
            return self._send(504, {"ok": False, "error": "timeout"})
        except Exception as e:
            return self._send(500, {"ok": False, "error": str(e)[:300]})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), H).serve_forever()
