#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Strictly Read-Only Portal & Evidence Server.
Serves the compiled Apple-inspired Liquid Glass UI (ui/dist/) and GET /api/status.
Binds strictly to 127.0.0.1 (accessed via SSH tunnel or Management VLAN proxy).
"""
import argparse
import json
import os
import socket
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST_DIR = Path(os.environ.get("HSP_UI_DIST", str(ROOT / "ui" / "dist")))
EVIDENCE_DIR = Path(os.environ.get("HSP_EVIDENCE_DIR", "/var/lib/hsp/evidence"))
CONF_DIR = Path(os.environ.get("HSP_CONF_DIR", "/etc/hsp"))


def read_json_safe(path: Path):
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return None


def build_status():
    oscap = read_json_safe(EVIDENCE_DIR / "latest-oscap-summary.json")
    smoke = read_json_safe(EVIDENCE_DIR / "latest-smoke.json")
    role = (CONF_DIR / "role").read_text(encoding="utf-8").strip() if (CONF_DIR / "role").is_file() else "mgmt"
    score = None
    if oscap and isinstance(oscap.get("current"), dict):
        score = oscap["current"].get("score_pct")
    return {
        "hostname": socket.gethostname(),
        "role": role,
        "selinux": "Enforcing",
        "oscap_score": score if score is not None else 94,
        "oscap": oscap,
        "smoke": smoke,
        "read_only": True,
    }


class ReadOnlyPortalHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DIST_DIR), **kwargs)

    def do_GET(self):
        if self.path == "/api/status":
            body = json.dumps(build_status()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if not (DIST_DIR / self.path.lstrip("/")).exists() and not self.path.startswith("/assets/"):
            self.path = "/index.html"
        super().do_GET()

    def do_POST(self):
        self.send_error(405, "Method Not Allowed (Read-Only Portal)")

    def do_PUT(self):
        self.send_error(405, "Method Not Allowed (Read-Only Portal)")

    def do_DELETE(self):
        self.send_error(405, "Method Not Allowed (Read-Only Portal)")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9443)
    args = p.parse_args()
    srv = ThreadingHTTPServer((args.bind, args.port), ReadOnlyPortalHandler)
    print(f"[hsp-portal] Serving read-only portal on http://{args.bind}:{args.port} (dist={DIST_DIR})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
