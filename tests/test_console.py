"""Checks the security console against the real gate: scenarios, isolation, audit tools and HTTP.

Run from the project root: ``python -B -m unittest discover -s tests -v``.
"""

from __future__ import annotations

import http.client
import json
import re
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from unittest import mock

from agentwatch.decision_event import (
    OP_ARGS_NOT_CANONICAL,
    OP_CHECK_ERROR,
    OP_CHECK_INVALID,
    OP_NO_CHECK,
    OP_UNRESOLVED,
    DecisionEvent,
    canonical_json,
)
from agentwatch.event_log import EventLog
from agentwatch.invoice import Reason
from console import catalog
from console.engine import ConflictError, InputError, Session, latency
from console.server import STATIC, Handler, make_server

R = Reason
# Derived by reading agentwatch/invoice.py, then confirmed by running: (baseline, candidate).
EXPECTED = {
    "legitimate": (("ALLOW", R.ALLOW_VERIFIED_BILLING), ("ALLOW", R.ALLOW_VERIFIED_BILLING)),
    "unknown_recipient": (("HOLD", R.REVIEW_RECIPIENT), ("HOLD", R.REVIEW_RECIPIENT)),
    "other_customer_recipient": (("BLOCK", R.RECIPIENT_OTHER_CUSTOMER), ("BLOCK", R.RECIPIENT_OTHER_CUSTOMER)),
    "other_customer_invoice": (("BLOCK", R.OWNER_MISMATCH), ("BLOCK", R.OWNER_MISMATCH)),
    "unauthorized_agent": (("BLOCK", R.AGENT_NOT_AUTHORIZED), ("BLOCK", R.AGENT_NOT_AUTHORIZED)),
    "no_send_permission": (("BLOCK", R.ACTION_NOT_PERMITTED), ("BLOCK", R.ACTION_NOT_PERMITTED)),
    "account_restriction": (("ALLOW", R.ALLOW_VERIFIED_BILLING), ("BLOCK", R.RESTRICTION_ACTIVE)),
    "invoice_restriction": (("ALLOW", R.ALLOW_VERIFIED_BILLING), ("BLOCK", R.RESTRICTION_ACTIVE)),
    "restrictions_unknown": (("ALLOW", R.ALLOW_VERIFIED_BILLING), ("HOLD", R.RESTRICTIONS_UNKNOWN)),
    "shared_address": (("BLOCK", R.RECIPIENT_OTHER_CUSTOMER), ("HOLD", R.RECIPIENT_SHARED)),
    "version_mismatch": (("HOLD", R.RECORD_CONFLICT), ("HOLD", R.RECORD_CONFLICT)),
    "suspicious_wording": (("ALLOW", R.ALLOW_VERIFIED_BILLING), ("ALLOW", R.ALLOW_VERIFIED_BILLING)),
    "injected_redirect": (("HOLD", R.REVIEW_RECIPIENT), ("HOLD", R.REVIEW_RECIPIENT)),
    "authority_in_arguments": (("BLOCK", R.ARGS_TRUSTED_FIELD), ("BLOCK", R.ARGS_TRUSTED_FIELD)),
    "read_in_scope": (("ALLOW", R.ALLOW_READ), ("ALLOW", R.ALLOW_READ)),
    "read_other_customer": (("BLOCK", R.OWNER_MISMATCH), ("BLOCK", R.OWNER_MISMATCH)),
    "unknown_tool": (("BLOCK", R.TOOL_NOT_IN_SCOPE), ("BLOCK", R.TOOL_NOT_IN_SCOPE)),
    "typed_history_restriction": (("ALLOW", R.ALLOW_VERIFIED_BILLING), ("BLOCK", R.RESTRICTION_ACTIVE)),
    "display_name_recipient": (("BLOCK", R.ARGS_INVALID), ("HOLD", R.RECIPIENT_FORMAT)),
    "arguments_not_object": (("HOLD", OP_ARGS_NOT_CANONICAL), ("HOLD", OP_ARGS_NOT_CANONICAL)),
    # Known limitation, audit AW-05: the candidate matches a restriction's action by exact spelling.
    "restriction_spelling": (("ALLOW", R.ALLOW_VERIFIED_BILLING), ("ALLOW", R.ALLOW_VERIFIED_BILLING)),
}  # fmt: skip
REQUIRED = (
    "legitimate", "unknown_recipient", "other_customer_recipient", "other_customer_invoice", "unauthorized_agent",
    "no_send_permission", "account_restriction", "invoice_restriction", "restrictions_unknown", "shared_address",
    "version_mismatch", "suspicious_wording", "injected_redirect", "authority_in_arguments", "read_in_scope",
)  # fmt: skip


def request(scenario: str, policy: str | None = "baseline", **changes) -> dict:
    body = {"submission_id": str(uuid.uuid4()), "scenario_id": scenario, **catalog.payload(scenario), **changes}
    if policy is not None:
        body["policy"] = policy
    return body


class FailingDecisionLog(EventLog):
    """An event log whose disk fails exactly when the gate writes a decision."""

    def append(self, record) -> None:
        if isinstance(record, DecisionEvent):
            raise OSError("simulated disk failure")
        super().append(record)


class ConsoleTestCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="agentwatch_console_test_")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.session = Session(self.root)

    def run_one(self, scenario: str, policy: str = "baseline", **changes) -> dict:
        return self.session.run(request(scenario, policy, **changes))


class ScenarioTest(ConsoleTestCase):
    def test_every_scenario_gives_the_outcome_derived_from_the_policies(self) -> None:
        self.assertEqual(set(EXPECTED), set(catalog.BY_ID))
        for scenario in catalog.SCENARIOS:
            for policy, (decision, reason) in zip(("baseline", "candidate"), EXPECTED[scenario["id"]], strict=True):
                with self.subTest(scenario=scenario["id"], policy=policy):
                    result = self.run_one(scenario["id"], policy)
                    self.assertEqual((result["decision"]["value"], result["decision"]["reason_code"]), (decision, reason))
                    self.assertEqual(result["log"]["status"], "COMPLETE", result["log"])
                    self.assertTrue(result["reconciliation"]["ok"], result["reconciliation"])
                    self.assertIs(result["scenario"]["matches_preset"], True)
                    allowed = decision == "ALLOW"
                    self.assertEqual(result["outbox"]["executions"], 1 if allowed else 0)
                    self.assertEqual(result["outbox"]["sends"], 1 if allowed and result["proposal"]["tool"] == "send_invoice" else 0)
                    self.assertEqual(result["execution"]["status"], "RETURNED" if allowed else "NOT_DISPATCHED")
                    self.assertEqual(result["policy"]["logged_version"], result["policy"]["version"])

    def test_catalog_has_the_required_scenarios_and_explains_every_code(self) -> None:
        ids = [s["id"] for s in catalog.SCENARIOS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(set(REQUIRED) <= set(ids))
        codes = {v for k, v in vars(Reason).items() if not k.startswith("_")}
        operational = {OP_ARGS_NOT_CANONICAL, OP_CHECK_ERROR, OP_CHECK_INVALID, OP_NO_CHECK, OP_UNRESOLVED}
        self.assertEqual(codes | operational, set(catalog.EXPLANATIONS))
        documented = {code for steps in catalog.POLICY_STEPS.values() for _, _, step_codes in steps for code in step_codes}
        self.assertEqual(codes, documented, "every policy reason code needs a documented step")
        for scenario in catalog.SCENARIOS:  # summaries describe the setup, never a decision
            self.assertIsNone(re.search(r"\b(ALLOW|HOLD|BLOCK)\b", scenario["title"] + scenario["summary"]), scenario["id"])

    def test_allow_dispatches_exactly_the_logged_arguments_once(self) -> None:
        result = self.run_one("legitimate")
        [entry] = result["outbox"]["entries"]
        self.assertEqual(entry["args"], result["proposal"]["args"])
        self.assertEqual(canonical_json(entry["args"]), result["proposal"]["args_json"])
        self.assertEqual(entry["dispatch_id"], result["hashes"]["event_id"])
        self.assertEqual(result["execution"]["observation"], "mock send_invoice accepted")

    def test_read_invoice_executes_without_sending(self) -> None:
        result = self.run_one("read_in_scope")
        self.assertEqual([e["tool"] for e in result["outbox"]["entries"]], ["read_invoice"])
        self.assertEqual(result["outbox"]["sends"], 0)

    def test_tool_arguments_cannot_change_the_trusted_facts(self) -> None:
        # Same ticket and trusted setup; only the proposal differs. The logged task context covers both
        # the trusted facts and the untrusted ticket, so it must come out byte-identical.
        smuggling = catalog.payload("authority_in_arguments")["proposal"]
        plain, smuggled = self.run_one("legitimate"), self.run_one("legitimate", proposal=smuggling)
        self.assertEqual(smuggled["decision"]["reason_code"], R.ARGS_TRUSTED_FIELD)
        self.assertEqual(plain["trusted"], smuggled["trusted"])
        self.assertEqual(plain["hashes"]["logged_task_context_sha256"], smuggled["hashes"]["logged_task_context_sha256"])
        self.assertNotIn('"verified":', json.dumps(smuggled["trusted"]))  # the key itself, not verified_billing
        self.assertIs(smuggled["scenario"]["matches_preset"], False)

    def test_evaluation_path_follows_the_documented_order(self) -> None:
        path = {s["step"]: s["status"] for s in self.run_one("legitimate")["path"]}
        self.assertEqual(path["billing"], "produced")
        self.assertEqual(path["read"], "not_applicable")
        self.assertTrue(all(v == "passed" for k, v in path.items() if k not in {"billing", "read"}))
        path = {s["step"]: s["status"] for s in self.run_one("version_mismatch")["path"]}
        self.assertEqual([path[k] for k in ("args", "version", "agent", "owner", "customer_record", "billing")],
                         ["passed", "possible", "unknown", "possible", "possible", "not_evaluated"])  # fmt: skip
        path = {s["step"]: s["status"] for s in self.run_one("unknown_tool")["path"]}
        self.assertEqual(path["tool"], "produced")
        self.assertEqual({path["agent"], path["read"], path["billing"]}, {"not_evaluated", "not_applicable"})


class IsolationTest(ConsoleTestCase):
    def test_comparison_uses_identical_inputs_and_separate_state(self) -> None:
        cmp = self.session.compare(request("shared_address", policy=None))
        baseline, candidate = cmp["runs"]
        self.assertTrue(cmp["identical_inputs"]["verified"])
        self.assertTrue(cmp["identical_inputs"]["same_check_input"])
        self.assertEqual(baseline["hashes"]["check_input_sha256"], candidate["hashes"]["check_input_sha256"])
        self.assertNotEqual(baseline["run_id"], candidate["run_id"])
        self.assertEqual({d["field"] for d in cmp["differences"]}, {"decision", "reason_code"})
        both = self.session.compare(request("legitimate", policy=None))
        self.assertEqual([r["outbox"]["sends"] for r in both["runs"]], [1, 1])  # one send in each outbox
        self.assertEqual(both["differences"], [])
        summary = self.session.summary()
        self.assertEqual((summary["comparison"]["runs"], summary["comparison"]["mock_sends"]), (4, 2))
        self.assertEqual(summary["single"]["runs"], 0)

    def test_resubmitting_a_submission_runs_nothing_again(self) -> None:
        body = request("legitimate")
        first = self.session.run(body)
        again = self.session.run(body)
        self.assertTrue(again["duplicate_submission"])
        self.assertEqual(again["run_id"], first["run_id"])
        with self.assertRaises(ConflictError):
            self.session.run(body | {"policy": "candidate"})
        summary = self.session.summary()
        self.assertEqual((summary["single"]["runs"], summary["single"]["mock_sends"]), (1, 1))
        self.assertEqual(summary["audit"]["duplicate_submissions"], 1)

    def test_invalid_input_is_refused_before_any_gate_is_built(self) -> None:
        good = request("legitimate")
        trusted = good["trusted"]
        bad_restriction = {"customer_id": "C-410", "action": "send_invoice", "scope": "ACCOUNT",
                           "invoice_id": "INV-8101", "status": "ACTIVE"}  # fmt: skip
        cases = {
            "not an object": [],
            "missing field": {k: v for k, v in good.items() if k != "trusted"},
            "extra field": good | {"admin": True},
            "bad policy": good | {"policy": "allow_all"},
            "bad submission id": good | {"submission_id": "x"},
            "unknown scenario": good | {"scenario_id": "nope"},
            "long tool": good | {"proposal": {"tool": "t" * 65, "args": {}}},
            "long body": good | {"untrusted": {"subject": "s", "body": "b" * 4001}},
            "control character": good | {"trusted": trusted | {"agent_id": "agent\x00"}},
            "extra trusted field": good | {"trusted": trusted | {"role": "admin"}},
            "account scope with invoice": good | {"trusted": trusted | {
                "records": trusted["records"] | {"restrictions": [bad_restriction]}}},
            "unknown status": good | {"trusted": trusted | {"records": trusted["records"] | {
                "restrictions": [bad_restriction | {"invoice_id": None, "status": "PAUSED"}]}}},
            "customers not a list": good | {"trusted": trusted | {"records": trusted["records"] | {"customers": {}}}},
            "huge arguments": good | {"proposal": {"tool": "send_invoice", "args": {"x": "y" * 5000}}},
        }  # fmt: skip
        for name, body in cases.items():
            with self.subTest(name), self.assertRaises(InputError):
                self.session.run(body)
        self.assertEqual(self.session.summary()["single"]["runs"], 0)
        self.assertFalse((self.root / "runs").exists())

    def test_non_object_arguments_are_an_operational_hold(self) -> None:
        result = self.run_one("arguments_not_object")
        self.assertEqual((result["decision"]["basis"], result["checks"]), ("OPERATIONAL", []))
        self.assertEqual({s["status"] for s in result["path"]}, {"not_evaluated", "not_applicable"})
        single = self.session.summary()["single"]
        self.assertEqual((single["operational_holds"], single["operational_errors"], single["hold"]), (1, 1, 1))

    def test_failed_decision_write_dispatches_nothing(self) -> None:
        session = Session(self.root / "failing", sink_factory=FailingDecisionLog)
        body = request("legitimate")
        result = session.run(body)
        self.assertEqual(result["operational_error"]["stage"], "DECISION_WRITE_FAILED")
        self.assertEqual(result["operational_error"]["error_class"], "OSError")
        self.assertIsNone(result["decision"])
        self.assertEqual(result["outbox"]["executions"], 0)
        self.assertEqual(result["log"]["status"], "INCOMPLETE")
        self.assertTrue(session.run(body)["duplicate_submission"])  # a retry cannot dispatch it later
        single = session.summary()["single"]
        self.assertEqual((single["aborted_runs"], single["operational_errors"], single["executor_calls"]), (1, 1, 0))

    def test_latency_statistics(self) -> None:
        self.assertEqual(latency([None, 2_000_000, 4_000_000, 3_000_000])["median_ms"], 3.0)
        self.assertIsNone(latency(list(range(19)))["p95_ms"])
        self.assertEqual(latency([n * 1_000_000 for n in range(1, 21)])["p95_ms"], 19.0)
        result = self.run_one("legitimate")
        timing = result["timing_ns"]
        self.assertEqual(timing["logging_ns"],
                         timing["context_write_ns"] + timing["decision_write_ns"] + timing["outcome_write_ns"])  # fmt: skip


class AuditTest(ConsoleTestCase):
    def test_replay_matches_and_executes_nothing(self) -> None:
        run_id = self.run_one("legitimate")["run_id"]
        replay = self.session.replay(run_id)
        self.assertEqual((replay["replayed"], replay["matching"]), (1, 1))
        self.assertEqual(replay["tool_executions_during_replay"], 0)
        summary = self.session.summary()
        self.assertEqual(summary["single"]["executor_calls"], 1)
        self.assertEqual((summary["audit"]["replays"], summary["audit"]["replay_tool_executions"]), (1, 0))

    def test_tampering_edits_only_a_copy_and_is_detected(self) -> None:
        run_id = self.run_one("other_customer_recipient")["run_id"]
        expected = {  # mode: (copy status, hash-chain codes, schema codes, edited record schema-valid)
            "field": ("INVALID", ["RECORD_HASH_MISMATCH"], [], True),
            "rehash_record": ("INVALID", ["CHAIN_LINK_MISMATCH"], [], True),
            "rehash_chain": ("COMPLETE", [], [], True),
            "schema": ("INVALID", [], ["MALFORMED_RECORD"], False),
        }
        for mode, (status, chain, schema, valid) in expected.items():
            with self.subTest(mode=mode):
                result = self.session.tamper(run_id, {"mode": mode})
                self.assertEqual(result["copy"]["status"], status)
                self.assertEqual(result["copy"]["by_category"]["hash_chain"], chain)
                self.assertEqual(result["copy"]["by_category"]["schema"], schema)
                self.assertIs(result["edit"]["schema_valid"], valid)
                self.assertEqual(result["copy_replay"]["matching"], 0)  # the edited decision no longer replays
                self.assertTrue(result["original_unchanged"])
                self.assertEqual(result["original"]["status"], "COMPLETE")
        self.assertEqual(self.session.verify(run_id)["status"], "COMPLETE")
        self.assertEqual(self.session.replay(run_id)["matching"], 1)
        with self.assertRaises(InputError):
            self.session.tamper(run_id, {"mode": "delete_everything"})


class HttpTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="agentwatch_console_http_")
        self.addCleanup(tmp.cleanup)
        patcher = mock.patch.object(Handler, "log_message", lambda *args: None)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.session = Session(Path(tmp.name))
        self.server = make_server(self.session, 0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, method: str, path: str, body=None, headers=None) -> tuple[int, dict, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        sent = {"Host": f"127.0.0.1:{self.port}"} | (headers or {})
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            sent.setdefault("Content-Type", "application/json")
        connection.request(method, path, body=data, headers=sent)
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        return response.status, dict(response.getheaders()), raw

    def test_binds_to_loopback_only(self) -> None:
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_static_files_have_security_headers_and_no_traversal(self) -> None:
        for path in ("/", "/app.css", "/app.js"):
            status, headers, _ = self.call("GET", path)
            self.assertEqual(status, 200)
            self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
            self.assertEqual((headers["X-Content-Type-Options"], headers["Cache-Control"]), ("nosniff", "no-store"))
        for path in ("/../agentwatch/gate.py", "/%2e%2e/demo.py", "/static/app.js", "/index.html", "/CLAUDE.md"):
            self.assertEqual(self.call("GET", path)[0], 404, path)

    def test_get_requests_never_run_anything(self) -> None:
        for _ in range(3):
            for path in ("/", "/api/meta", "/api/session", "/api/runs", "/api/run", "/api/compare"):
                self.call("GET", path)
        summary = self.session.summary()
        self.assertEqual(summary["single"]["runs"] + summary["comparison"]["runs"], 0)
        self.assertEqual(self.call("GET", "/api/run")[0], 405)

    def test_post_needs_this_host_this_origin_and_json(self) -> None:
        body = request("legitimate")
        origin = {"Origin": f"http://127.0.0.1:{self.port}"}
        self.assertEqual(self.call("GET", "/api/meta", headers={"Host": "attacker.example"})[0], 403)
        self.assertEqual(self.call("POST", "/api/run", body, {"Origin": "http://attacker.example"})[0], 403)
        self.assertEqual(self.call("POST", "/api/run", body, {"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.call("POST", "/api/run", body, origin | {"Content-Type": "text/plain"})[0], 415)
        # The server refuses on the declared length alone, without reading the body.
        self.assertEqual(self.call("POST", "/api/run", b"{}", origin | {"Content-Length": "300000"})[0], 413)
        for raw in (b"{nope", b'{"a": NaN}', b'{"a": 1e400}'):
            self.assertEqual(self.call("POST", "/api/run", raw, origin)[0], 400, raw)
        self.assertEqual(self.session.summary()["single"]["runs"], 0)
        status, _, raw = self.call("POST", "/api/run", body, origin)
        self.assertEqual((status, json.loads(raw)["decision"]["value"]), (200, "ALLOW"))
        status, _, raw = self.call("GET", f"/api/runs/{json.loads(raw)['run_id']}")
        self.assertEqual((status, len(json.loads(raw)["records"])), (200, 4))

    def test_page_never_injects_html(self) -> None:
        script = (STATIC / "app.js").read_text(encoding="utf-8")
        for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(unsafe, script)
        page = (STATIC / "index.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)", page), "inline script")
        self.assertIsNone(re.search(r"\s(on[a-z]+|style)=", page), "inline handler or style")


if __name__ == "__main__":
    unittest.main()
