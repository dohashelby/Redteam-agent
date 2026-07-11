from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/search":
            q = params.get("q", [""])[0]
            if "'" in q or '"' in q:
                self._send(500, f"SQLite syntax error near {q}")
                return
            self._send(200, f"<html><body>Search results for {q}</body></html>")
            return

        self._send(404, "not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode(errors="replace")

        if parsed.path == "/api/search":
            try:
                data = json.loads(raw or "{}")
            except json.JSONDecodeError:
                self._send(400, '{"error":"invalid json"}', "application/json")
                return

            q = str(data.get("q", ""))
            if "'" in q or '"' in q:
                self._send(500, json.dumps({"error": f"SQLite syntax error near {q}"}), "application/json")
                return
            self._send(200, json.dumps({"results": [f"Search results for {q}"]}), "application/json")
            return

        self._send(404, "not found")

    def log_message(self, format: str, *args) -> None:
        return

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8") -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "18080"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Demo vulnerable app listening on http://127.0.0.1:{port}/search?q=hello")
    server.serve_forever()
