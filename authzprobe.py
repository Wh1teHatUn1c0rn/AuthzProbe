#!/usr/bin/env python3
"""AuthzProbe: finds broken authorization in REST APIs from their OpenAPI spec.

Give it the spec and two ordinary users' credentials. It maps every operation,
learns which object IDs belong to which user, then checks for:

  BOLA / IDOR        user B can read user A's objects                 (OWASP API1)
  Missing auth       an operation the spec protects answers without credentials (API2)
  BFLA               an admin-looking operation answers to an ordinary user  (API5)
  Mass assignment    user A can set read-only or privileged fields     (API3)

Read-only by default. Mass assignment needs --allow-writes and only touches user A's
own objects, restoring the original value afterwards. Standard library only
(PyYAML is used for YAML specs if installed).

Only test APIs you own or are authorized to test.
"""
import argparse
import copy
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

__version__ = "1.0.0"

HTTP_METHODS = ("get", "put", "post", "delete", "patch")
PRIVILEGED_FIELDS = {
    "role": "admin", "roles": ["admin"], "isAdmin": True, "is_admin": True, "admin": True,
    "isStaff": True, "verified": True, "is_verified": True, "permissions": ["*"],
    "balance": 999999, "credits": 999999, "plan": "enterprise",
}
ADMIN_HINT = re.compile(r"(^|/)(admin|internal|manage|management|staff|superuser)(/|$)", re.I)


# ---------------------------------------------------------------- spec

def load_spec(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if path.lower().endswith((".yaml", ".yml")):
        try:
            import yaml
        except ImportError:
            sys.exit("YAML specs need PyYAML (pip install pyyaml), or convert the spec to JSON.")
        return yaml.safe_load(text)
    return json.loads(text)


def resolve(spec, node, depth=0):
    """Follow local $refs (#/components/...)."""
    while isinstance(node, dict) and "$ref" in node and depth < 20:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        node = spec
        for part in ref[2:].split("/"):
            node = node.get(part.replace("~1", "/").replace("~0", "~"), {})
        depth += 1
    return node


def schema_properties(spec, schema, depth=0):
    """Flatten a schema's properties, following $ref and allOf."""
    schema = resolve(spec, schema or {})
    props = dict(schema.get("properties", {}))
    if depth < 5:
        for sub in schema.get("allOf", []):
            props.update(schema_properties(spec, sub, depth + 1))
    return {k: resolve(spec, v) for k, v in props.items()}


class Operation:
    def __init__(self, spec, path, method, op, path_item):
        self.path, self.method = path, method.upper()
        self.op_id = op.get("operationId") or f"{self.method} {path}"
        self.tags = [t.lower() for t in op.get("tags", [])]
        params = [resolve(spec, p) for p in path_item.get("parameters", []) + op.get("parameters", [])]
        self.path_params = [p["name"] for p in params if p.get("in") == "path"]
        # [] means public; an empty requirement {} among the options means authentication is optional
        security = op.get("security", spec.get("security", []))
        self.requires_auth = bool(security) and all(security)
        self.privileged = bool(ADMIN_HINT.search(path)) or any(t in ("admin", "internal") for t in self.tags) \
            or bool(op.get("x-admin") or op.get("x-privileged"))
        body = resolve(spec, op.get("requestBody", {}))
        schema = resolve(spec, body.get("content", {}).get("application/json", {}).get("schema", {}))
        self.body_props = schema_properties(spec, schema) if schema else {}

    def __repr__(self):
        return f"{self.method} {self.path}"


def operations(spec):
    ops = []
    for path, item in (spec.get("paths") or {}).items():
        item = resolve(spec, item)
        for method in HTTP_METHODS:
            if method in item:
                ops.append(Operation(spec, path, method, item[method], item))
    return ops


def read_only_fields(spec):
    """Every property any schema marks readOnly."""
    fields = set()
    for schema in (spec.get("components", {}).get("schemas", {}) or {}).values():
        for name, prop in schema_properties(spec, schema).items():
            if prop.get("readOnly"):
                fields.add(name)
    return fields


# ---------------------------------------------------------------- ID bookkeeping

def stem(name):
    """orderId, order_id, orders, Order -> order"""
    s = re.sub(r"(_?id|Id|ID)$", "", name).lower().replace("_", "").replace("-", "")
    return s[:-1] if s.endswith("s") and len(s) > 3 else s


def param_stem(op, param):
    s = stem(param)
    if s in ("", "id"):  # /orders/{id}: use the segment before the parameter
        segs = [x for x in op.path.split("/") if x]
        i = segs.index("{" + param + "}") if "{" + param + "}" in segs else len(segs)
        return stem(segs[i - 1]) if i > 0 else ""
    return s


def harvest(path, data, out):
    """Collect object IDs from a JSON response: {stem: set(values)}."""
    collection = stem([s for s in path.split("/") if s and not s.startswith("{")][-1]) if path.strip("/") else ""

    def walk(node, owner):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, (int, str)) and not isinstance(v, bool):
                    if k.lower() == "id" and owner:
                        out.setdefault(owner, set()).add(str(v))
                    elif re.search(r"(_id|Id)$", k):
                        out.setdefault(stem(k), set()).add(str(v))
                elif isinstance(v, (dict, list)):
                    # {"orders": [...]} names its objects; wrappers like {"data": [...]} keep the path's name
                    walk(v, owner if k.lower() in ("data", "items", "results", "content") else stem(k))
        elif isinstance(node, list):
            for item in node:
                walk(item, owner)

    walk(data, collection)
    return out


# ---------------------------------------------------------------- HTTP

class Client:
    def __init__(self, base_url, headers, timeout=10, insecure=False, delay=0.0):
        self.base = base_url.rstrip("/")
        self.headers = headers
        self.timeout = timeout
        self.ctx = ssl._create_unverified_context() if insecure else None
        self.delay = delay
        self.sent = 0

    def request(self, method, path, body=None, auth=True):
        url = self.base + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("User-Agent", f"AuthzProbe/{__version__}")
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if auth:
            for name, value in self.headers.items():
                req.add_header(name, value)
        if self.delay:
            time.sleep(self.delay)
        self.sent += 1
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
                raw = resp.read()
                status = resp.status
        except urllib.error.HTTPError as e:
            raw, status = e.read() or b"", e.code
        except urllib.error.URLError as e:
            return 0, None, str(e.reason).encode()
        try:
            parsed = json.loads(raw) if raw else None
        except ValueError:
            parsed = None
        return status, parsed, raw


def fill(path, values):
    for name, value in values.items():
        path = path.replace("{" + name + "}", urllib.parse.quote(str(value), safe=""))
    return path


def parse_headers(items):
    out = {}
    for item in items or []:
        name, sep, value = item.partition(":")
        if not sep:
            raise ValueError(f"expected 'Header-Name: value', got {item!r}")
        out[name.strip()] = value.strip()
    return out


# ---------------------------------------------------------------- probing

class Probe:
    def __init__(self, spec, client_a, client_b, allow_writes=False, seed_a=None, seed_b=None, verbose=False):
        self.spec = spec
        self.a, self.b = client_a, client_b
        self.allow_writes = allow_writes
        self.verbose = verbose
        self.ops = operations(spec)
        self.ids = {"a": {k: set(v) for k, v in (seed_a or {}).items()},
                    "b": {k: set(v) for k, v in (seed_b or {}).items()}}
        self.findings = []

    def log(self, msg):
        if self.verbose:
            print("   ", msg)

    def add(self, kind, severity, op, detail, evidence):
        self.findings.append({"type": kind, "severity": severity, "operation": repr(op),
                              "operationId": op.op_id, "detail": detail, "evidence": evidence})
        print(f"  [{severity.upper():>6}] {kind}: {op!r} - {detail}")

    def own_ids(self, who, op, param):
        return sorted(self.ids[who].get(param_stem(op, param), set()))

    def discover(self):
        """Call every parameterless GET as both users and learn whose IDs are whose."""
        for op in self.ops:
            if op.method != "GET" or op.path_params:
                continue
            for who, client in (("a", self.a), ("b", self.b)):
                status, data, _ = client.request("GET", op.path)
                if 200 <= status < 300 and data is not None:
                    harvest(op.path, data, self.ids[who])
        # an ID both users see (shared or public object) proves nothing about ownership
        for key in set(self.ids["a"]) & set(self.ids["b"]):
            shared = self.ids["a"][key] & self.ids["b"][key]
            self.ids["a"][key] -= shared
        print(f"[*] Learned IDs for user A: { {k: sorted(v) for k, v in self.ids['a'].items() if v} }")
        print(f"[*] Learned IDs for user B: { {k: sorted(v) for k, v in self.ids['b'].items() if v} }")

    def values_for(self, op, who="a"):
        values = {}
        for p in op.path_params:
            ids = self.own_ids(who, op, p)
            if not ids:
                return None
            values[p] = ids[0]
        return values

    def check_missing_auth(self, op):
        if not op.requires_auth or op.method != "GET":
            return
        values = self.values_for(op) if op.path_params else {}
        if values is None:
            return
        path = fill(op.path, values)
        status, _, _ = self.a.request(op.method, path, auth=False)
        self.log(f"no credentials {op.method} {path} -> {status}")
        if 200 <= status < 300:
            self.add("missing authentication", "high", op,
                     "answers without any credentials although the spec requires authentication",
                     {"path": path, "status_without_auth": status})

    def check_bola(self, op):
        if op.method != "GET" or not op.path_params:
            return
        values = self.values_for(op, "a")
        if values is None:
            self.log(f"skip {op!r}: no IDs known for user A")
            return
        path = fill(op.path, values)
        status_a, data_a, raw_a = self.a.request("GET", path)
        status_b, data_b, raw_b = self.b.request("GET", path)
        self.log(f"BOLA {path}: A -> {status_a}, B -> {status_b}")
        if not (200 <= status_a < 300 and 200 <= status_b < 300):
            return
        same = data_a is not None and data_a == data_b
        mentions = any(str(v) in raw_b.decode(errors="replace") for v in values.values())
        if same or mentions:
            self.add("BOLA / IDOR", "high", op, "user B can read an object that belongs to user A",
                     {"path": path, "status_owner": status_a, "status_other_user": status_b, "identical_body": same})

    def check_bfla(self, op):
        if not op.privileged or op.method != "GET":
            return
        values = self.values_for(op, "b") if op.path_params else {}
        if values is None:
            return
        path = fill(op.path, values)
        status, _, _ = self.b.request("GET", path)
        self.log(f"BFLA {path} as B -> {status}")
        if 200 <= status < 300:
            self.add("broken function level authorization", "high", op,
                     "an admin-looking operation answers to an ordinary user", {"path": path, "status": status})

    def check_mass_assignment(self, op, ro_fields):
        if not self.allow_writes or op.method not in ("PATCH", "PUT") or not op.path_params:
            return
        values = self.values_for(op, "a")
        if values is None:
            return
        path = fill(op.path, values)
        status, before, _ = self.a.request("GET", path)
        if not (200 <= status < 300 and isinstance(before, dict)):
            return
        documented = set(op.body_props)
        candidates = {f: v for f, v in PRIVILEGED_FIELDS.items() if f in before or f in ro_fields}
        candidates.update({f: "authzprobe" for f in ro_fields & set(before) if f not in candidates and f != "id"})
        for field, value in candidates.items():
            if field in documented and field not in ro_fields:
                continue                      # the API documents this field as writable
            if before.get(field) == value:
                continue
            body = {field: value} if op.method == "PATCH" else dict(copy.deepcopy(before), **{field: value})
            st, _, _ = self.a.request(op.method, path, body)
            _, after, _ = self.a.request("GET", path)
            changed = isinstance(after, dict) and after.get(field) == value
            self.log(f"mass assignment {field}={value!r} on {path}: write -> {st}, changed={changed}")
            if changed:
                self.add("mass assignment", "high", op,
                         f"user A set '{field}' to {value!r}, a field the API should not accept",
                         {"path": path, "field": field, "was": before.get(field), "now": after.get(field)})
                restore = {field: before.get(field)} if op.method == "PATCH" else before
                self.a.request(op.method, path, restore)

    def run(self):
        print(f"[*] {len(self.ops)} operations in the spec")
        self.discover()
        ro_fields = read_only_fields(self.spec)
        for op in self.ops:
            self.check_missing_auth(op)
            self.check_bola(op)
            self.check_bfla(op)
            self.check_mass_assignment(op, ro_fields)
        return self.findings


def parse_seed(items):
    out = {}
    for item in items or []:
        name, _, values = item.partition("=")
        out.setdefault(stem(name), set()).update(v.strip() for v in values.split(",") if v.strip())
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(prog="authzprobe", description="Find BOLA, missing auth, BFLA and mass assignment "
                                     "from an OpenAPI spec. Only test APIs you are authorized to test.")
    parser.add_argument("--version", action="version", version=f"AuthzProbe {__version__}")
    parser.add_argument("--spec", required=True, help="OpenAPI 3 spec, JSON (or YAML with PyYAML)")
    parser.add_argument("--base-url", help="API base URL (default: the spec's first server)")
    parser.add_argument("--user-a", action="append", required=True, metavar="HEADER", help="user A's auth header, e.g. 'Authorization: Bearer ...' (repeatable)")
    parser.add_argument("--user-b", action="append", required=True, metavar="HEADER", help="user B's auth header (repeatable)")
    parser.add_argument("--ids-a", action="append", metavar="NAME=V1,V2", help="IDs user A owns, if they cannot be discovered (e.g. userId=17)")
    parser.add_argument("--ids-b", action="append", metavar="NAME=V1,V2", help="IDs user B owns")
    parser.add_argument("--allow-writes", action="store_true", help="enable mass assignment tests (PATCH/PUT on user A's own objects, restored afterwards)")
    parser.add_argument("--delay", type=float, default=0.0, help="seconds between requests")
    parser.add_argument("--insecure", action="store_true", help="do not verify TLS certificates (lab targets only)")
    parser.add_argument("-v", "--verbose", action="store_true", help="show every request decision")
    parser.add_argument("-o", "--output", help="write findings as JSON")
    args = parser.parse_args(argv)

    spec = load_spec(args.spec)
    base = args.base_url or ((spec.get("servers") or [{}])[0].get("url"))
    if not base or not base.startswith(("http://", "https://")):
        parser.error("give --base-url (the spec has no absolute server URL)")
    try:
        a = Client(base, parse_headers(args.user_a), insecure=args.insecure, delay=args.delay)
        b = Client(base, parse_headers(args.user_b), insecure=args.insecure, delay=args.delay)
    except ValueError as e:
        parser.error(str(e))

    print(f"[*] Target {base}")
    probe = Probe(spec, a, b, args.allow_writes, parse_seed(args.ids_a), parse_seed(args.ids_b), args.verbose)
    findings = probe.run()
    print(f"[*] {a.sent + b.sent} requests, {len(findings)} finding(s)")
    if not args.allow_writes:
        print("[*] Mass assignment was not tested (read-only run). Add --allow-writes to test it.")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump({"target": base, "findings": findings}, fh, indent=2)
        print(f"[*] Saved to {args.output}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
