#!/usr/bin/env python3
"""Minimal static HTTPS host for a signed release manifest and payload.

Serves only regular files under --root, only GET/HEAD, with no directory
listing and no path traversal. TLS is required; this is a local/test host and
a public deployment must front it with a publicly trusted certificate.
"""
import argparse
import http.server
import os
import posixpath
import ssl
import urllib.parse

CONTENT_TYPES = {
    ".json": "application/json",
    ".ps1": "text/plain; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}


class Handler(http.server.BaseHTTPRequestHandler):
    root = ""

    def _resolve(self):
        path = urllib.parse.urlsplit(self.path).path
        rel = posixpath.normpath(urllib.parse.unquote(path)).lstrip("/")
        if rel in ("", "."):
            return None
        full = os.path.realpath(os.path.join(self.root, rel))
        if full != self.root and not full.startswith(self.root + os.sep):
            return None
        if not os.path.isfile(full):
            return None
        return full

    def _send_headers(self, length, name):
        self.send_response(200)
        self.send_header("Content-Type", CONTENT_TYPES.get(os.path.splitext(name)[1], "application/octet-stream"))
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def do_GET(self):
        full = self._resolve()
        if full is None:
            self.send_error(404)
            return
        with open(full, "rb") as fh:
            body = fh.read()
        self._send_headers(len(body), full)
        self.wfile.write(body)

    def do_HEAD(self):
        full = self._resolve()
        if full is None:
            self.send_error(404)
            return
        self._send_headers(os.path.getsize(full), full)

    def do_POST(self):
        self.send_error(405)

    def do_PUT(self):
        self.send_error(405)

    def do_DELETE(self):
        self.send_error(405)

    def list_directory(self, path):
        self.send_error(404)
        return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--listen", default="127.0.0.1:18450")
    args = parser.parse_args()
    host, _, port = args.listen.rpartition(":")
    root = os.path.realpath(args.root)
    if not os.path.isdir(root):
        parser.error("--root must be an existing directory")
    Handler.root = root
    httpd = http.server.ThreadingHTTPServer((host, int(port)), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print("release static server listening on https://%s:%s" % (host, port), flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
