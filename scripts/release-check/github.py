"""The local GitHub of update-path.sh, in its container.

  python3 -I github.py WEB MOVED LOG CERT KEY

It serves the files under WEB on 127.0.0.1:443, answers 404 for any other
path, and sends the old address of a repository with a new name to the new
one. MOVED has one line "OLD NEW" for each such repository; it is read for
each request, so a case can change it. LOG gets one line for each answer:
STATUS HOST PATH.
"""

import http.server
import os
import ssl
import sys

web, moved, log, cert, key = sys.argv[1:]


def redirect(host, path):
    """Returns (the address of a 301 or None, the path of the file)."""
    # GitHub answers so for a repository that has a new name (seen on
    # 2026-12-27 with two public repositories): 301 to the new name, and in
    # the API 301 to the number of the repository.
    with open(moved) as f:
        names = [line.split() for line in f]
    for number, (old, new) in enumerate(names, 1):
        if host == "github.com" and path.startswith("/%s/" % old):
            return "https://github.com/%s/%s" % (new, path[len("/%s/" % old):]), path
        if host == "api.github.com" and path.startswith("/repos/%s/" % old):
            return "https://api.github.com/repositories/%d/%s" % (number, path[len("/repos/%s/" % old):]), path
        if host == "api.github.com" and path.startswith("/repositories/%d/" % number):
            return None, "/repos/%s/%s" % (new, path.split("/", 3)[3])
    return None, path


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self, status, body=b"", location=None):
        with open(log, "a") as f:
            f.write("%d %s %s\n" % (status, self.headers.get("Host", ""), self.path))
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        location, path = redirect(self.headers.get("Host", ""), self.path)
        if location:
            self.answer(301, location=location)
            return
        name = os.path.normpath(web + path)
        if not name.startswith(web + "/") or not os.path.isfile(name):
            self.answer(404, b"Not Found")
            return
        with open(name, "rb") as f:
            self.answer(200, f.read())

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
