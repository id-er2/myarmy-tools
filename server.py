import base64, io, json, os, socket, ssl, subprocess, urllib.request, uuid, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ.get("TOOLS_KEY", "")
BASE = os.environ.get("TOOLS_DIR", "/opt/tools")
OWNER = "id-er2"
TOOLS = {
    "headercheck": "headercheck.py", "dnslookup": "dnslookup.py", "cidr": "cidr.py",
    "hashcheck": "hashcheck.py", "passcheck": "passcheck.py", "passgen": "passgen.py",
    "decode": "decode.py", "ioc": "ioc.py", "logcheck": "logcheck.py", "mailauth": "mailauth.py",
    "cve": "cve.py", "certinfo": "certinfo.py", "twarchive": "twarchive.py", "secretscan": "secretscan.py",
    "fimcheck": "fimcheck.py", "ruleeval": "ruleeval.py", "pcapsum": "pcapsum.py", "metacheck": "metacheck.py",
    "depcheck": "depcheck.py", "confaudit": "confaudit.py", "aicheck": "aicheck.py", "unshorten": "unshorten.py",
    "phishcheck": "phishcheck.py", "netlab": "netlab.py", "logshare": "logshare.py", "sweep": "sweep.py",
}


def ensure_dir(name):
    d = os.path.join(BASE, name)
    if os.path.isdir(d) and os.listdir(d):
        return d
    os.makedirs(BASE, exist_ok=True)
    url = "https://codeload.github.com/%s/%s/zip/refs/heads/main" % (OWNER, name)
    with urllib.request.urlopen(url, timeout=45) as r:
        blob = r.read()
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        z.extractall(BASE)
    root = os.path.join(BASE, "%s-main" % name)
    if os.path.isdir(root) and not os.path.isdir(d):
        os.rename(root, d)
    return d


def fetch_tool(name):
    d = ensure_dir(name)
    script = os.path.join(d, TOOLS[name])
    if os.path.isfile(script):
        return script
    if not os.path.isfile(script):
        for cur, _dirs, files in os.walk(d):
            if TOOLS[name] in files:
                return os.path.join(cur, TOOLS[name])
        raise RuntimeError("script not found in %s" % name)
    return script


KV = os.path.join(BASE, "kv.json")

def kv_load():
    try:
        with open(KV, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def kv_save(d):
    tmp = KV + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False)
    os.replace(tmp, KV)


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        try:
            b = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json; charset=utf-8")
            self.send_header("content-length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        except Exception:
            pass

    def do_GET(self):
        self._send(200, {"ok": True, "version": 7, "kv": True, "tools": sorted(TOOLS)})

    def do_POST(self):
        try:
            if self.path == "/upload":
                n = int(self.headers.get("content-length", "0") or 0)
                if n > 12 * 1024 * 1024:
                    return self._send(413, {"ok": False, "error": "file too large (max 12MB)"})
                body = json.loads(self.rfile.read(n) or b"{}")
                raw = str(body.get("data") or "")
                if raw.startswith("data:") and "," in raw[:80]:
                    raw = raw.split(",", 1)[1]
                blob = base64.b64decode(raw)
                name = str(body.get("name") or "file.bin")
                safe = "".join(ch for ch in name if ch.isalnum() or ch in "._-")[-60:] or "file.bin"
                updir = os.path.join(BASE, "uploads")
                os.makedirs(updir, exist_ok=True)
                path = os.path.join(updir, "%s_%s" % (uuid.uuid4().hex[:8], safe))
                with open(path, "wb") as f:
                    f.write(blob)
                return self._send(200, {"ok": True, "path": path, "name": safe, "bytes": len(blob)})
            if self.path == "/pdftotext":
                n = int(self.headers.get("content-length", "0") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                path = str(body.get("path") or "")
                if not os.path.isfile(path):
                    return self._send(400, {"ok": False, "error": "file not found"})
                try:
                    from pypdf import PdfReader
                except Exception as e:
                    return self._send(500, {"ok": False, "error": "pypdf missing: %s" % e})
                try:
                    reader = PdfReader(path)
                    pages = []
                    for pg in reader.pages[:40]:
                        pages.append(pg.extract_text() or "")
                    text = "\n".join(pages).strip()
                    limit = int(body.get("limit") or 12000)
                    return self._send(200, {"ok": True, "pages": len(reader.pages),
                                            "chars": len(text), "text": text[:limit]})
                except Exception as e:
                    return self._send(500, {"ok": False, "error": "%s: %s" % (type(e).__name__, str(e)[:200])})
            if self.path == "/ytdl":
                n = int(self.headers.get("content-length", "0") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                url = str(body.get("url") or "")
                if not url.startswith("http"):
                    return self._send(400, {"ok": False, "error": "bad url"})
                outdir = os.path.join(BASE, "dl")
                os.makedirs(outdir, exist_ok=True)
                cmd = ["yt-dlp", "--no-playlist", "-f", "b", "--no-warnings",
                       "-o", os.path.join(outdir, "%(id)s.%(ext)s"), url]
                try:
                    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
                except FileNotFoundError:
                    return self._send(500, {"ok": False, "error": "yt-dlp not installed"})
                except subprocess.TimeoutExpired:
                    return self._send(504, {"ok": False, "error": "yt-dlp timeout"})
                files = []
                if os.path.isdir(outdir):
                    files = sorted((os.path.join(outdir, f) for f in os.listdir(outdir)),
                                   key=lambda f: os.path.getmtime(f), reverse=True)
                newest = files[0] if files else None
                return self._send(200, {"ok": p.returncode == 0, "code": p.returncode,
                                        "file": newest,
                                        "bytes": (os.path.getsize(newest) if newest else 0),
                                        "stdout": (p.stdout or "")[-700:],
                                        "stderr": (p.stderr or "")[-900:]})
            if self.path not in ("/run", "/kv"):
                return self._send(404, {"ok": False, "error": "not found"})
            if KEY and self.headers.get("x-tools-key") != KEY:
                return self._send(401, {"ok": False, "error": "unauthorized"})
            if self.path == "/kv":
                n = int(self.headers.get("content-length", "0") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                op = str(body.get("op", "get"))
                key = str(body.get("key", ""))
                data = kv_load()
                if op == "set":
                    data[key] = body.get("value")
                    kv_save(data)
                    return self._send(200, {"ok": True, "key": key})
                if op == "del":
                    data.pop(key, None)
                    kv_save(data)
                    return self._send(200, {"ok": True, "key": key})
                if op == "list":
                    return self._send(200, {"ok": True, "keys": sorted(data.keys())})
                return self._send(200, {"ok": True, "key": key, "value": data.get(key)})
            n = int(self.headers.get("content-length", "0") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            tool = str(body.get("tool", ""))
            args = [str(a) for a in (body.get("args") or [])]
            if body.get("arg"):
                args = [str(body["arg"])] + args
            if tool not in TOOLS:
                return self._send(400, {"ok": False, "error": "unknown tool", "tools": sorted(TOOLS)})
            if tool == "passgen" and (not args or args[0] not in ("password", "phrase")):
                if args and args[0].isdigit():
                    args = ["password", "--length", args[0]] + args[1:]
                else:
                    args = ["password"] + args
            if tool == "certinfo" and args and not args[0].startswith("-") and not os.path.isfile(args[0]):
                target = args[0].split("://")[-1].split("/")[0]
                host, _, port = target.partition(":")
                port = int(port or 443)
                ctx = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=15) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ss:
                        pem = ssl.DER_cert_to_PEM_cert(ss.getpeercert(True))
                tmp = os.path.join("/tmp", "cert_%s.pem" % host)
                with open(tmp, "w", encoding="ascii") as f:
                    f.write(pem)
                args = [tmp] + args[1:]
            if tool == "netlab":
                workdir = ensure_dir(tool)
                script = None
                cmd = ["python3", "-m", "netlab"] + args
            else:
                workdir = None
                script = fetch_tool(tool)
                cmd = ["python3", script] + args
            want_json = body.get("json", True)
            if want_json:
                cmd.append("--json")
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, cwd=workdir)
            if want_json and p.returncode != 0 and "unrecognized arguments: --json" in (p.stderr or ""):
                cmd = cmd[:-1]
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, cwd=workdir)
            out = (p.stdout or "").strip()
            try:
                data = json.loads(out)
            except Exception:
                data = {"raw": out[:4000]}
            return self._send(200, {"ok": p.returncode == 0, "tool": tool, "code": p.returncode,
                                    "result": data, "stderr": (p.stderr or "").strip()[:600]})
        except subprocess.TimeoutExpired:
            return self._send(504, {"ok": False, "error": "timeout"})
        except Exception as e:
            return self._send(500, {"ok": False, "error": "%s: %s" % (type(e).__name__, str(e)[:300])})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), H).serve_forever()
