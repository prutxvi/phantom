#!/usr/bin/env python3
"""Tiny deliberately-vulnerable web app for testing phantom.py. NOT for production."""
import http.server
import socketserver
import sqlite3
import subprocess
import urllib.request
import urllib.parse
import os

PORT = 8765
DB = "/tmp/phantom_test.db"

if not os.path.exists(DB):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, desc TEXT)")
    c.execute("INSERT INTO items VALUES (1, 'Widget', 'A useful widget')")
    c.execute("INSERT INTO items VALUES (2, 'Gadget', 'A shiny gadget')")
    c.execute("INSERT INTO items VALUES (3, 'Doohickey', 'A mysterious doohickey')")
    conn.commit()
    conn.close()

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # silence

    def _send(self, code, body, headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query)

        if path == "/":
            html = """<html><head><title>Test Shop</title></head><body>
<h1>Test Shop</h1>
<a href="/item?id=1">Item 1</a><br>
<a href="/item?id=2">Item 2</a><br>
<a href="/file?name=readme.txt">Readme</a><br>
<a href="/search?q=test">Search</a><br>
<a href="/redirect?url=https://example.com">External link</a><br>
<a href="/fetch?url=http://127.0.0.1:8765/">Internal fetch</a><br>
</body></html>"""
            self._send(200, html)

        elif path == "/item":
            item_id = params.get("id", [""])[0]
            conn = sqlite3.connect(DB)
            c = conn.cursor()
            # VULNERABLE: string interpolation into SQL
            try:
                c.execute(f"SELECT id, name, desc FROM items WHERE id = {item_id}")
                row = c.fetchone()
                conn.close()
                if row:
                    self._send(200, f"<h1>{row[1]}</h1><p>{row[2]}</p>")
                else:
                    self._send(200, "<h1>Not found</h1>")
            except Exception as e:
                self._send(500, f"<h1>Error</h1><pre>{e}</pre>")

        elif path == "/file":
            name = params.get("name", [""])[0]
            # VULNERABLE: direct path join, no sanitization
            try:
                with open(name, "r") as f:
                    content = f.read()
                self._send(200, f"<pre>{content}</pre>")
            except Exception as e:
                self._send(404, f"<h1>Not found</h1><pre>{e}</pre>")

        elif path == "/search":
            q = params.get("q", [""])[0]
            # VULNERABLE: reflected XSS
            html = f"<h1>Search results for: {q}</h1><p>No results found.</p>"
            self._send(200, html)

        elif path == "/redirect":
            url = params.get("url", [""])[0]
            # VULNERABLE: open redirect
            self._send(302, b"", {"Location": url})

        elif path == "/fetch":
            url = params.get("url", [""])[0]
            # VULNERABLE: SSRF
            try:
                resp = urllib.request.urlopen(url, timeout=3)
                body = resp.read().decode(errors="replace")[:2000]
                self._send(200, f"<pre>{body}</pre>")
            except Exception as e:
                self._send(500, f"<h1>Fetch failed</h1><pre>{e}</pre>")

        elif path == "/ping":
            host = params.get("host", [""])[0]
            # VULNERABLE: command injection
            try:
                out = subprocess.run(f"ping -c 1 {host}", shell=True,
                                     capture_output=True, timeout=10)
                self._send(200, f"<pre>{out.stdout.decode()}</pre>")
            except Exception as e:
                self._send(500, f"<h1>Ping failed</h1><pre>{e}</pre>")

        else:
            self._send(404, "<h1>404</h1>")

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

if __name__ == "__main__":
    with Server(("127.0.0.1", PORT), Handler) as httpd:
        print(f"vuln_target listening on http://127.0.0.1:{PORT}")
        httpd.serve_forever()
