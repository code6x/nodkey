#!/usr/bin/env python3
"""A small fake Telegram Bot API for test/move/ci.sh.

    python3 -I faketg.py CERT KEY OWNER DIR

It listens with TLS on 127.0.0.1:443, for any token. For each message with
a button "Approve...", it appends a line to DIR/asks, and taps that button
as the user OWNER, unless there is a file DIR/no-tap. It taps each button
"Resume". A file DIR/do is one thing that the owner does, and goes away:
"revoke" taps the newest button "Revoke" of a grant, and each other text is
a message to the bot, such as "/pause". It is a test program only: never
use it with a real broker.
"""

import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CERT, KEY, OWNER, DIR = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]

lock = threading.Condition()
state = {"message": int(time.time()), "update": int(time.time()), "updates": [], "revoke": None}


def tap(message_id, chat, markup, data):
    """Queues a tap of the owner. The caller has the lock."""
    state["update"] += 1
    state["updates"].append({"update_id": state["update"], "callback_query": {
        "id": "tap%d" % state["update"], "data": data, "chat_instance": "1",
        "from": {"id": OWNER, "is_bot": False, "first_name": "Test"},
        "message": {"message_id": message_id, "date": 1, "text": "the text",
                    "chat": {"id": chat, "type": "private"}, "reply_markup": markup}}})
    lock.notify_all()


def owner_does():
    """Does what the file DIR/do says, again and again."""
    path = DIR + "/do"
    while True:
        time.sleep(0.1)
        try:
            with open(path, encoding="utf-8") as f:
                what = f.read().strip()
        except FileNotFoundError:
            continue
        with lock:
            if what == "revoke":
                if state["revoke"]:
                    tap(*state["revoke"])
            else:
                state["message"] += 1
                state["update"] += 1
                state["updates"].append({"update_id": state["update"], "message": {
                    "message_id": state["message"], "date": int(time.time()), "text": what,
                    "from": {"id": OWNER, "is_bot": False, "first_name": "Test"},
                    "chat": {"id": OWNER, "type": "private"}}})
                lock.notify_all()
        os.remove(path)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        method = self.path.rsplit("/", 1)[-1]
        chat = req.get("chat_id", 0)
        result = True
        if method == "getMe":
            result = {"id": 1, "is_bot": True, "first_name": "Test", "username": "example_bot"}
        elif method == "getUpdates":
            result = self.updates(int(req.get("offset") or 0), int(req.get("timeout") or 0))
        elif method == "getChat":
            result = {"id": chat, "type": "private"}
        elif method.startswith("editMessage"):
            self.keep_revoke(req.get("message_id", 0), chat, req.get("reply_markup") or {})
            result = {"message_id": req.get("message_id", 0), "date": 1, "text": "the text", "chat": {"id": chat, "type": "private"}}
        elif method == "sendMessage":
            markup = req.get("reply_markup") or {}
            with lock:
                state["message"] += 1
                message_id = state["message"]
            result = {"message_id": message_id, "date": 1, "text": "the text", "chat": {"id": chat, "type": "private"}}
            for row in markup.get("inline_keyboard") or []:
                if row and "Resume" in row[0].get("text", ""):
                    with lock:
                        tap(message_id, chat, markup, row[0]["callback_data"])
                    break
                if row and "Approve" in row[0].get("text", ""):
                    threading.Thread(target=self.approve, args=(message_id, chat, markup, row[0]["callback_data"]), daemon=True).start()
                    break
        body = json.dumps({"ok": True, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def approve(message_id, chat, markup, data):
        with lock:
            with open(DIR + "/asks", "a", encoding="utf-8") as f:
                f.write(data.split(":")[0] + "\n")
        if os.path.exists(DIR + "/no-tap"):
            return
        time.sleep(0.5)  # the broker has the ID of the message by then
        with lock:
            tap(message_id, chat, markup, data)

    @staticmethod
    def keep_revoke(message_id, chat, markup):
        for row in markup.get("inline_keyboard") or []:
            if row and row[0].get("text", "") == "Revoke":
                with lock:
                    state["revoke"] = (message_id, chat, markup, row[0]["callback_data"])

    @staticmethod
    def updates(offset, timeout):
        def due():
            state["updates"] = [u for u in state["updates"] if u["update_id"] >= offset]
            return state["updates"]
        with lock:
            lock.wait_for(due, timeout=min(max(timeout, 1), 50))
            return list(due())

    def log_message(self, fmt, *args):
        pass  # the path has the token


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(CERT, KEY)
server = ThreadingHTTPServer(("127.0.0.1", 443), Handler)
server.daemon_threads = True
threading.Thread(target=owner_does, daemon=True).start()
server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
server.serve_forever()
