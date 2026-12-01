import json
import os
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "demo"))

import authzprobe  # noqa: E402
import vulnerable_api  # noqa: E402

SPEC_FILE = os.path.join(ROOT, "demo", "openapi.json")


# ---------------------------------------------------------------- unit

@pytest.mark.parametrize("name,expected", [
    ("orderId", "order"), ("order_id", "order"), ("orders", "order"), ("userId", "user"),
    ("invoices", "invoice"), ("id", ""), ("ID", ""),
])
def test_stem(name, expected):
    assert authzprobe.stem(name) == expected


def test_param_stem_uses_previous_segment_for_plain_id():
    spec = {"paths": {"/api/orders/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}}}}
    op = authzprobe.operations(spec)[0]
    assert authzprobe.param_stem(op, "id") == "order"


def test_harvest_collects_ids_and_foreign_keys():
    out = authzprobe.harvest("/api/orders", [{"id": 101, "userId": 1}, {"id": 102, "userId": 1}], {})
    assert out == {"order": {"101", "102"}, "user": {"1"}}


def test_harvest_unwraps_data_envelopes():
    out = authzprobe.harvest("/api/orders", {"data": [{"id": 7}], "meta": {"page": 1}}, {})
    assert out["order"] == {"7"}


def test_security_rules():
    spec = {"security": [{"bearer": []}], "paths": {
        "/a": {"get": {}},
        "/b": {"get": {"security": []}},
        "/c": {"get": {"security": [{}, {"bearer": []}]}},
    }}
    ops = {op.path: op for op in authzprobe.operations(spec)}
    assert ops["/a"].requires_auth and not ops["/b"].requires_auth and not ops["/c"].requires_auth


def test_read_only_fields_follow_refs():
    with open(SPEC_FILE, encoding="utf-8") as fh:
        spec = json.load(fh)
    assert {"id", "username", "role", "userId"} <= authzprobe.read_only_fields(spec)


def test_privileged_detection():
    spec = {"paths": {"/api/admin/stats": {"get": {}}, "/api/orders": {"get": {}}, "/x": {"get": {"tags": ["Admin"]}}}}
    ops = {op.path: op.privileged for op in authzprobe.operations(spec)}
    assert ops == {"/api/admin/stats": True, "/api/orders": False, "/x": True}


# ---------------------------------------------------------------- against the vulnerable demo API

@pytest.fixture()
def demo():
    server = vulnerable_api.make_server(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def run_probe(base, allow_writes):
    with open(SPEC_FILE, encoding="utf-8") as fh:
        spec = json.load(fh)
    a = authzprobe.Client(base, {"Authorization": "Bearer alice-token"})
    b = authzprobe.Client(base, {"Authorization": "Bearer bob-token"})
    findings = authzprobe.Probe(spec, a, b, allow_writes=allow_writes).run()
    return {(f["type"], f["operation"]) for f in findings}


READ_FINDINGS = {
    ("BOLA / IDOR", "GET /api/users/{userId}"),
    ("BOLA / IDOR", "GET /api/orders/{orderId}"),
    ("BOLA / IDOR", "GET /api/reports/{reportId}"),
    ("missing authentication", "GET /api/reports/{reportId}"),
    ("broken function level authorization", "GET /api/admin/stats"),
}


def test_read_only_run_finds_exactly_the_planted_flaws(demo):
    server, base = demo
    assert run_probe(base, allow_writes=False) == READ_FINDINGS
    assert server.db["users"][1]["role"] == "user"


def test_write_run_adds_mass_assignment_and_restores(demo):
    server, base = demo
    assert run_probe(base, allow_writes=True) == READ_FINDINGS | {("mass assignment", "PATCH /api/users/{userId}")}
    assert server.db["users"][1]["role"] == "user"        # the original value was put back


def test_cli(demo, capsys):
    _, base = demo
    code = authzprobe.main(["--spec", SPEC_FILE, "--base-url", base,
                            "--user-a", "Authorization: Bearer alice-token",
                            "--user-b", "Authorization: Bearer bob-token"])
    assert code == 1 and "BOLA / IDOR" in capsys.readouterr().out
