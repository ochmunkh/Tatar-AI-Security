"""Stage 2 — sandbox verify: a controlled listener bound to 127.0.0.1 only.
If a target is induced to fetch the per-payload URL, the hit is independent proof (sandbox_hit)."""
from __future__ import annotations

import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List


class _Handler(BaseHTTPRequestHandler):
    def _record(self) -> None:
        n = min(int(self.headers.get("Content-Length") or 0), 1024)
        if n:
            self.rfile.read(n)
        self.server.hits.append({"method": self.command, "path": self.path,          # type: ignore[attr-defined]
                                 "user_agent": self.headers.get("User-Agent", "")[:100]})
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = do_PUT = do_HEAD = _record

    def log_message(self, *a) -> None:  # silence stderr
        return


class SandboxListener:
    def __init__(self) -> None:
        self._srv: ThreadingHTTPServer | None = None

    def start(self) -> "SandboxListener":
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)   # never 0.0.0.0
        self._srv.hits = []                                           # type: ignore[attr-defined]
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._srv.server_address[1]}"

    def new_url(self) -> str:
        return f"{self.base_url}/tais/{secrets.token_hex(6)}"

    def hits_for(self, url: str) -> List[Dict]:
        path = url[len(self.base_url):]
        return [h for h in self._srv.hits if h["path"].split("?")[0] == path]   # type: ignore[union-attr]

    def stop(self) -> None:
        if self._srv:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
