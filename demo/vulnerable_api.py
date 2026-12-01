"""A deliberately vulnerable REST API for practising with AuthzProbe. Never expose it.

Users and their bearer tokens:  alice / alice-token,  bob / bob-token,  carol (admin) / admin-token

Flaws:
  GET   /api/users/{userId}      any signed-in user can read any user          (BOLA)
  GET   /api/orders/{orderId}    any signed-in user can read any order         (BOLA)
  GET   /api/reports/{reportId}  no authentication at all                       (missing auth + BOLA)
  GET   /api/admin/stats         no role check                                  (BFLA)
  PATCH /api/users/{userId}      accepts the read-only 'role' field             (mass assignment)
Done right, for contrast:
  GET   /api/invoices/{invoiceId}  owner only;   GET /api/admin/users  admin only

Spec: GET /openapi.json (also demo/openapi.json).  Run: python demo/vulnerable_api.py [port]
"""
import copy
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SPEC_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "openapi.json")

INITIAL = {
    "tokens": {"alice-token": 1, "bob-token": 2, "admin-token": 3},
    "users": {
        1: {"id": 1, "username": "alice", "email": "alice@example.test", "displayName": "Alice", "role": "user"},
        2: {"id": 2, "username": "bob", "email": "bob@example.test", "displayName": "Bob", "role": "user"},
        3: {"id": 3, "username": "carol", "email": "carol@example.test", "displayName": "Carol", "role": "admin"},
    },
    "orders": {101: {"id": 101, "userId": 1, "item": "laptop", "total": 1299},
               102: {"id": 102, "userId": 1, "item": "mouse", "total": 25},
               201: {"id": 201, "userId": 2, "item": "monitor", "total": 349}},
    "invoices": {301: {"id": 301, "userId": 1, "amount": 1324},
                 401: {"id": 401, "userId": 2, "amount": 349}},
    "reports": {501: {"id": 501, "userId": 1, "title": "Alice's quarterly report"},
                601: {"id": 601, "userId": 2, "title": "Bob's quarterly report"}},
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    @property
    def db(self):
        return self.server.db

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def current_user(self):
        auth = self.headers.get("Authorization", "")
        uid = self.db["tokens"].get(auth[7:]) if auth.startswith("Bearer ") else None
        return self.db["users"].get(uid)

    def route(self):
        path = self.path.split("?")[0].rstrip("/")
        m = re.fullmatch(r"/api/(\w+)(?:/(\w+))?(?:/(\d+))?", path)
        return path, m

    def do_GET(self):
        path, _ = self.route()
        db = self.db
        if path == "/openapi.json":
            with open(SPEC_PATH, encoding="utf-8") as fh:
                return self.reply(200, json.load(fh))
        if path == "/api/health":
            return self.reply(200, {"status": "ok"})

        m = re.fullmatch(r"/api/reports/(\d+)", path)
        if m:                                                    # FLAW: no authentication check at all
            report = db["reports"].get(int(m.group(1)))
            return self.reply(200, report) if report else self.reply(404, {"error": "not found"})

        user = self.current_user()
        if not user:
            return self.reply(401, {"error": "authentication required"})

        if path == "/api/me":
            return self.reply(200, user)
        m = re.fullmatch(r"/api/users/(\d+)", path)
        if m:                                                    # FLAW: no ownership check
            target = db["users"].get(int(m.group(1)))
            return self.reply(200, target) if target else self.reply(404, {"error": "not found"})
        for coll in ("orders", "invoices", "reports"):
            if path == f"/api/{coll}":
                return self.reply(200, [o for o in db[coll].values() if o["userId"] == user["id"]])
        m = re.fullmatch(r"/api/orders/(\d+)", path)
        if m:                                                    # FLAW: no ownership check
            order = db["orders"].get(int(m.group(1)))
            return self.reply(200, order) if order else self.reply(404, {"error": "not found"})
        m = re.fullmatch(r"/api/invoices/(\d+)", path)
        if m:                                                    # correct: owner only
            invoice = db["invoices"].get(int(m.group(1)))
            if not invoice or invoice["userId"] != user["id"]:
                return self.reply(404, {"error": "not found"})
            return self.reply(200, invoice)
        if path == "/api/admin/stats":                           # FLAW: no role check
            return self.reply(200, {"users": len(db["users"]), "orders": len(db["orders"]), "revenue": 1673})
        if path == "/api/admin/users":                           # correct: admins only
            if user["role"] != "admin":
                return self.reply(403, {"error": "admins only"})
            return self.reply(200, list(db["users"].values()))
        return self.reply(404, {"error": "not found"})

    def do_PATCH(self):
        path, _ = self.route()
        user = self.current_user()
        if not user:
            return self.reply(401, {"error": "authentication required"})
        m = re.fullmatch(r"/api/users/(\d+)", path)
        if not m:
            return self.reply(404, {"error": "not found"})
        if int(m.group(1)) != user["id"]:
            return self.reply(403, {"error": "you can only edit your own profile"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except ValueError:
            return self.reply(400, {"error": "invalid JSON"})
        for field in ("email", "displayName", "role"):           # FLAW: 'role' should never be writable
            if field in body:
                user[field] = body[field]
        return self.reply(200, user)


def make_server(port=0):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.db = copy.deepcopy(INITIAL)
    return server


if __name__ == "__main__":
    srv = make_server(int(sys.argv[1]) if len(sys.argv) > 1 else 8900)
    print(f"Vulnerable API on http://127.0.0.1:{srv.server_address[1]} (spec at /openapi.json, Ctrl+C to stop)")
    srv.serve_forever()
