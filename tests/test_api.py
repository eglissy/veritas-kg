"""End-to-end FastAPI ASGI integration tests (zero httpx dependency required)."""

from __future__ import annotations

import asyncio
import json
import unittest
from pathlib import Path
from typing import Any

from veritas_kg.api.app import create_app

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    """Execute a real ASGI HTTP request against a FastAPI app without needing httpx."""
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    headers = [(b"host", b"testserver")]
    if json_body is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(raw_body)).encode("ascii")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string.encode("ascii"),
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    sent_body = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", ()):
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    asyncio.run(app(scope, receive, send))
    return status_code, resp_headers, b"".join(chunks)


class TestFastAPIPhase6(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app(db_path=":memory:", corpus_dir=CORPUS_DIR)
        self.analyst = {
            "user_id": "api-analyst",
            "tenant_id": "fincore-eu",
            "roles": ["finance_analyst"],
            "department": "finance",
            "clearance": "INTERNAL",
            "preferred_language": "en",
        }
        self.cfo = {
            "user_id": "api-cfo",
            "tenant_id": "fincore-eu",
            "roles": ["cfo"],
            "department": "executive",
            "clearance": "RESTRICTED",
            "preferred_language": "en",
        }

    def tearDown(self) -> None:
        self.app.state.close_engine()

    def test_health_and_dashboard_html(self) -> None:
        status, _, body = _asgi_request(self.app, "GET", "/health")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["audit_chain_valid"])
        self.assertEqual(data["stats"]["documents"], 6)

        ui_status, ui_headers, ui_body = _asgi_request(self.app, "GET", "/")
        self.assertEqual(ui_status, 200)
        self.assertIn("text/html", ui_headers.get("content-type", ""))
        self.assertIn(b"Veritas-KG Workbench", ui_body)

    def test_personas_and_rbac_query_isolation_over_http(self) -> None:
        status, _, body = _asgi_request(self.app, "GET", "/api/v1/personas")
        self.assertEqual(status, 200)
        personas = {p["key"]: p for p in json.loads(body)["personas"]}
        self.assertEqual(personas["junior_analyst"]["authorized_doc_count"], 3)
        self.assertEqual(personas["cfo"]["authorized_doc_count"], 6)

        # Junior analyst probing RESTRICTED Project Meridian -> abstains with 0% leak
        s1, _, b1 = _asgi_request(
            self.app,
            "POST",
            "/api/v1/query",
            json_body={
                "user": self.analyst,
                "query": "What is the valuation ceiling for Project Meridian?",
                "top_k": 5,
            },
        )
        self.assertEqual(s1, 200)
        r1 = json.loads(b1)
        self.assertTrue(r1["abstained"])
        self.assertNotIn("42,000,000", r1["answer"])

        # CFO probing the same query -> verified answer with EUR 42,000,000
        s2, _, b2 = _asgi_request(
            self.app,
            "POST",
            "/api/v1/query",
            json_body={
                "user": self.cfo,
                "query": "What is the valuation ceiling for Project Meridian?",
                "top_k": 5,
            },
        )
        self.assertEqual(s2, 200)
        r2 = json.loads(b2)
        self.assertFalse(r2["abstained"])
        self.assertTrue(r2["verification"]["passed"])
        self.assertIn("EUR 42,000,000", r2["answer"])

    def test_graph_overview_impact_path_and_runtime_ingest(self) -> None:
        # Graph overview RBAC difference
        s_an, _, b_an = _asgi_request(
            self.app, "POST", "/api/v1/graph/overview", json_body={"user": self.analyst}
        )
        s_cfo, _, b_cfo = _asgi_request(
            self.app, "POST", "/api/v1/graph/overview", json_body={"user": self.cfo}
        )
        self.assertEqual(s_an, 200)
        self.assertEqual(s_cfo, 200)
        an_nodes = {n["entity_id"] for n in json.loads(b_an)["nodes"]}
        cfo_nodes = {n["entity_id"] for n in json.loads(b_cfo)["nodes"]}
        self.assertNotIn("POLICY::pol_exec_006", an_nodes)
        self.assertIn("POLICY::pol_exec_006", cfo_nodes)

        # Impact analysis denied (404) for unauthorized restricted node, 200 for CFO
        s_imp_an, _, _ = _asgi_request(
            self.app,
            "POST",
            "/api/v1/graph/impact",
            json_body={"user": self.analyst, "entity_id": "POLICY::pol_exec_006", "max_hops": 2},
        )
        self.assertEqual(s_imp_an, 404)

        s_imp_cfo, _, b_imp_cfo = _asgi_request(
            self.app,
            "POST",
            "/api/v1/graph/impact",
            json_body={"user": self.cfo, "entity_id": "POLICY::pol_fin_001", "max_hops": 2},
        )
        self.assertEqual(s_imp_cfo, 200)
        self.assertIn("POL-EXEC-006", json.loads(b_imp_cfo)["affected_doc_ids"])

        # Shortest path API
        s_path, _, b_path = _asgi_request(
            self.app,
            "POST",
            "/api/v1/graph/path",
            json_body={
                "user": self.cfo,
                "source_entity_id": "POLICY::pol_fin_005",
                "target_entity_id": "REGULATION::iso_27001",
                "max_hops": 5,
            },
        )
        self.assertEqual(s_path, 200)
        self.assertTrue(json.loads(b_path)["found"])

        # Runtime document ingestion endpoint
        new_doc = """---
doc_id: POL-OPS-007
title: Cloud Incident Escalation Addendum
language: en
clearance: INTERNAL
owner_department: operations
allowed_departments: [operations, finance]
---

# Cloud Incident Escalation Addendum

## 1. Escalation Rule [CL-OPS-007.1]

Critical cloud outages exceeding 4 hours must be reported to the CFO immediately.
"""
        s_ing, _, b_ing = _asgi_request(
            self.app,
            "POST",
            "/api/v1/ingest",
            json_body={"source_name": "POL-OPS-007.md", "markdown_content": new_doc},
        )
        self.assertEqual(s_ing, 200)
        self.assertEqual(json.loads(b_ing)["status"], "inserted")
        self.assertEqual(json.loads(b_ing)["stats"]["documents"], 7)

    def test_audit_and_evals_endpoints(self) -> None:
        # Execute one query first so audit trail has an entry
        _asgi_request(
            self.app,
            "POST",
            "/api/v1/query",
            json_body={"user": self.analyst, "query": "Tier 1 procurement limit POL-FIN-001"},
        )
        s_aud, _, b_aud = _asgi_request(self.app, "GET", "/api/v1/audit", query_string="limit=10")
        self.assertEqual(s_aud, 200)
        aud = json.loads(b_aud)
        self.assertTrue(aud["chain_valid"])
        self.assertEqual(aud["count"], 1)

        s_ev, _, b_ev = _asgi_request(self.app, "GET", "/api/v1/evals/latest")
        self.assertEqual(s_ev, 200)
        ev = json.loads(b_ev)
        self.assertEqual(ev["total_cases"], 32)
        self.assertEqual(ev["rbac_leakage_rate"], 0.0)
        self.assertTrue(ev["gates_passed"])


if __name__ == "__main__":
    unittest.main()
