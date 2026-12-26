#!/usr/bin/env python3
"""Local preview server for SteadKey Web Portal (serves dist/ on 127.0.0.1:8788)."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1] / "dist"


class Handler(SimpleHTTPRequestHandler):
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".mjs": "text/javascript; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".css": "text/css; charset=utf-8",
    }

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path in ("/flash", "/manage"):
            target = urlunsplit(("", "", parts.path + "/", parts.query, ""))
            self.send_response(301)
            self.send_header("Location", target)
            self.end_headers()
            return
        super().do_GET()


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8788), partial(Handler, directory=str(ROOT)))
    print("SteadKey Web Portal preview: http://127.0.0.1:8788/")
    server.serve_forever()
