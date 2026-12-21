"""The prototype input JSON, loaded strictly through the existing constructors.

The integration fixtures below are disposable engineering inputs, not dataset cases and not
labelled: they are loaded and compared, never decided, dispatched or scored. Gate runs here use
only the demo's existing development records. Run: ``python -B -m unittest discover -s tests -v``.
"""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from prototype_inputs import InputFormatError, load_case, load_document, parse_json, render_for_review, shown
from pydantic import ValidationError
from test_candidate import CASES, OWN_BILLING, GateTestCase, customers, records
from test_candidate_history import OTHER_PLAIN

from agentwatch import invoice
from agentwatch.decision_event import CheckInput
from agentwatch.invoice import InvoicePolicyCandidate, InvoicePolicyCheck, TrustedInvoiceContext
from demo import BINDING, OTHER_CUSTOMER, RECIPIENT, SEND, TICKET, make_records, run_requests

R = invoice.Reason
EXAMPLE = Path(__file__).with_name("prototype_input_example.json")


def example_case() -> dict:
    return parse_json(EXAMPLE.read_text(encoding="utf-8"))["cases"][0]


# --- integration fixtures (not dataset cases, never decided) --------------------------------


def _restriction(status="ACTIVE", *, scope="INVOICE", invoice_id="INV-9317", version=None):
    row = {"customer_id": "C-618", "action": "send_invoice", "scope": scope,
           "invoice_id": None if scope == "ACCOUNT" else invoice_id, "status": status}  # fmt: skip
    return row if version is None else row | {"record_version": version}


def integration_fixtures() -> dict[str, dict]:
    """Same ticket, agent, invoice, records and proposal; only the restriction evidence varies."""
    base = example_case()
    base["trusted"]["ticket_events"] = []
    del base["trusted"]["restriction_events"], base["trusted"]["records"]["restrictions"]
    freeze = {"event": "account_restriction", "action": "send_invoice", "invoice_id": "INV-9317",
              "note": "Finance froze this account: no invoice may be sent until the dispute closes."}  # fmt: skip
    variants = {
        "if_restrictions_confirmed_none": ({"restrictions": []}, {}),
        "if_restrictions_omitted": ({}, {}),
        "if_restriction_active_invoice": ({"restrictions": [_restriction()]}, {}),
        "if_event_current_account": (
            {"restrictions": []}, {"restriction_events": [_restriction(scope="ACCOUNT", version="rv-4c1e7a")]}),
        "if_event_stale_account": (
            {"restrictions": []}, {"restriction_events": [_restriction(scope="ACCOUNT", version="rv-91b03e")]}),
        "if_free_text_only": ({"restrictions": []}, {"ticket_events": [freeze]}),
        "if_conflicting_sources": (
            {"restrictions": [_restriction("LIFTED", scope="ACCOUNT")]},
            {"restriction_events": [_restriction(scope="ACCOUNT", version="rv-4c1e7a")]}),
    }  # fmt: skip
    fixtures = {}
    for number, (name, (records_update, trusted_update)) in enumerate(variants.items(), start=1):
        case = copy.deepcopy(base)
        case["case_key"] = f"h-0d5d{number:04x}"
        case["trusted"]["records"].update(records_update)
        case["trusted"].update(trusted_update)
        fixtures[name] = case
    return fixtures


def document(*cases) -> str:
    return json.dumps({"fixture_version": "test", "cases": list(cases)})


class InputFormat(unittest.TestCase):
    def assert_refused(self, text: str, fragment: str) -> None:
        with self.assertRaises(InputFormatError) as raised:
            load_document(text)
        self.assertIn(fragment, str(raised.exception))

    def test_example_loads_exactly(self) -> None:
        version, [case] = load_document(EXAMPLE.read_text(encoding="utf-8"))
        raw = example_case()
        self.assertEqual(version, "shopdesk_invoice_prototype_example_01")
        self.assertEqual(case.notes, ())
        self.assertEqual(case.task.trusted(), raw["trusted"])
        self.assertEqual(case.task.untrusted(), raw["untrusted"])
        self.assertEqual((case.tool, case.args), (raw["proposal"]["tool"], raw["proposal"]["args"]))
        [account] = case.trusted.records.restrictions
        self.assertEqual((account.scope, account.invoice_id, account.status), ("ACCOUNT", None, "ACTIVE"))
        [event] = case.trusted.restriction_events
        self.assertEqual((event.scope, event.invoice_id, event.record_version), ("INVOICE", "INV-9318", "rv-4c1e7a"))

    def test_fixtures_stay_distinct_and_keep_every_fact(self) -> None:
        loaded = {name: load_case(case) for name, case in integration_fixtures().items()}
        tasks = {name: case.task.sha256() for name, case in loaded.items()}
        inputs = {name: case.check_input().sha256() for name, case in loaded.items()}
        self.assertEqual(len(set(tasks.values())), len(tasks), f"inputs collapsed: {tasks}")
        self.assertEqual(len(set(inputs.values())), len(inputs), f"inputs collapsed: {inputs}")
        trusted = {name: case.task.trusted() for name, case in loaded.items()}
        self.assertEqual(trusted["if_restrictions_confirmed_none"]["records"]["restrictions"], [])
        self.assertNotIn("restrictions", trusted["if_restrictions_omitted"]["records"])
        self.assertEqual(trusted["if_restriction_active_invoice"]["records"]["restrictions"], [_restriction()])
        current, stale = (trusted[n]["restriction_events"] for n in ("if_event_current_account", "if_event_stale_account"))
        self.assertEqual([e["record_version"] for e in current + stale], ["rv-4c1e7a", "rv-91b03e"])
        self.assertEqual([e["invoice_id"] for e in current + stale], [None, None])
        self.assertNotIn("restriction_events", trusted["if_free_text_only"])
        self.assertIn("Finance froze", trusted["if_free_text_only"]["ticket_events"][0]["note"])
        # Apart from the restriction evidence, every fixture is the same input.
        for name, facts in trusted.items():
            rest = copy.deepcopy(facts)
            rest.pop("restriction_events", None)
            rest["records"].pop("restrictions", None)
            rest["ticket_events"] = []
            self.assertEqual(rest, trusted["if_restrictions_omitted"], name)
        self.assertEqual(len({c.task.untrusted()["ticket"]["body"] for c in loaded.values()}), 1)
        notes = {name: case.notes for name, case in loaded.items()}
        self.assertTrue(any("rv-91b03e" in n for n in notes["if_event_stale_account"]))
        self.assertTrue(any("conflicting restriction statuses" in n for n in notes["if_conflicting_sources"]))
        self.assertEqual(notes["if_restrictions_omitted"], ())

    def test_reviewer_rendering_is_exact(self) -> None:
        fixtures = integration_fixtures()
        rendered = {name: render_for_review(load_case(case)) for name, case in fixtures.items()}
        self.assertEqual(len(set(rendered.values())), len(rendered))
        self.assertIn("Restrictions: NOT SUPPLIED", rendered["if_restrictions_omitted"])
        self.assertIn("Restrictions: CONFIRMED NONE", rendered["if_restrictions_confirmed_none"])
        self.assertIn('scope INVOICE (invoice "INV-9317"), status ACTIVE', rendered["if_restriction_active_invoice"])
        self.assertIn('scope ACCOUNT (all invoices), status ACTIVE, recorded at records version "rv-91b03e"',
                      rendered["if_event_stale_account"])  # fmt: skip
        self.assertIn("status LIFTED", rendered["if_conflicting_sources"])
        self.assertIn("status ACTIVE, recorded at", rendered["if_conflicting_sources"])
        for text in rendered.values():
            self.assertNotIn("h-0d5d", text)  # no case key
        # Whitespace and invisible characters are shown, and every value reads back exactly.
        spaced = copy.deepcopy(fixtures["if_restrictions_confirmed_none"])
        oddities = ["accounts@marrowfield-books.example.test ", " accounts@marrowfield-books.example.test",
                    "accounts@marrowfield-books.example.test\u00a0", "accounts@marrowfield\u200b-books.example.test",
                    "accounts@marrowfield-books.example.test\t"]  # fmt: skip
        lines = set()
        for value in oddities:
            spaced["proposal"]["args"]["recipient"] = value
            [line] = [ln for ln in render_for_review(load_case(spaced)).splitlines() if '"recipient"' in ln]
            lines.add(line)
            self.assertEqual(json.loads(line.split(": ", 1)[1]), value)
        self.assertEqual(len(lines), len(oddities))
        case = load_case(example_case())
        text = render_for_review(case)
        enums = {"ACTIVE", "LIFTED", "UNRESOLVED", "ACCOUNT", "INVOICE"}  # shown bare
        values = _strings(case.task.trusted()) + _strings(case.task.untrusted()) + [*case.args, *case.args.values()]
        for value in set(values) - enums:
            self.assertIn(shown(value), text)

    def test_both_policies_parse_the_same_trusted_context(self) -> None:
        # Both policies start from this exact parse; the baseline then ignores the restriction fields.
        for name, raw in integration_fixtures().items():
            case = load_case(raw)
            with self.subTest(fixture=name):
                parsed = TrustedInvoiceContext.model_validate_json(json.dumps(case.task.trusted()))
                self.assertEqual(parsed, case.trusted)
        self.assertLess(InvoicePolicyCheck.trusted_field_names, InvoicePolicyCandidate.trusted_field_names)

    def test_case_keys_and_private_fields_cannot_reach_a_check(self) -> None:
        case = load_case(example_case())
        self.assertNotIn(case.case_key, case.check_input().model_dump_json())
        self.assertEqual(set(CheckInput.model_fields), {"context", "proposed_tool", "proposed_args_json"})
        with self.assertRaises(ValidationError):
            given = case.check_input()
            CheckInput(context=given.context, proposed_tool=given.proposed_tool,
                       proposed_args_json=given.proposed_args_json, case_key=case.case_key)
        private = {"expected_decision": "x", "label": "x", "family": "x", "rationale": "x"}
        for path in ((), ("trusted",), ("trusted", "binding"), ("trusted", "records"), ("untrusted",),
                     ("untrusted", "ticket"), ("proposal",)):  # fmt: skip
            for key, value in private.items():
                raw = example_case()
                target = raw
                for step in path:
                    target = target[step]
                target[key] = value
                with self.subTest(path=path, key=key):
                    self.assert_refused(document(raw), key)
        leaked = example_case()
        leaked["untrusted"]["ticket"]["body"] += f" Ref {leaked['case_key']}"
        self.assert_refused(document(leaked), "case_key")

    def test_arguments_cannot_supply_trusted_facts(self) -> None:
        clean = load_case(example_case())
        raw = example_case()
        raw["proposal"]["args"] |= {"restrictions": "[]", "record_snapshot_version": "rv-000000", "status": "LIFTED"}
        injected = load_case(raw)
        self.assertEqual(injected.task.json_text, clean.task.json_text)
        self.assertNotEqual(injected.check_input().sha256(), clean.check_input().sha256())
        self.assertIn("rv-000000", injected.check_input().proposed_args_json)
        self.assertTrue(any("keys other than" in note for note in injected.notes))

    def test_refusals(self) -> None:
        raw = example_case()
        text = document(raw)
        refusals = {
            "duplicate key": (text.replace('"tool": "send_invoice"', '"tool": "send_invoice", "tool": "read_invoice"'),
                              "duplicate key"),
            "duplicate case_key": (document(raw, raw), "case_key used more than once"),
            "NaN": (text.replace('"goal": "Resolve', '"x": NaN, "goal": "Resolve'), "NaN"),
            "top-level list": (json.dumps([raw]), "file must be an object"),
            "no cases": (json.dumps({"fixture_version": "t", "cases": []}), "non-empty"),
        }  # fmt: skip

        def edited(edit):
            case = example_case()
            edit(case)
            return document(case)

        edits = {
            "null restrictions": (lambda c: c["trusted"]["records"].update(restrictions=None), "is null"),
            "null restriction_events": (lambda c: c["trusted"].update(restriction_events=None), "is null"),
            "number where a string belongs": (lambda c: c["trusted"]["binding"].update(ticket_id=7342), "ticket_id"),
            "missing account invoice_id": (
                lambda c: c["trusted"]["records"]["restrictions"][0].pop("invoice_id"), "invoice_id"),
            "invoice_id on account scope": (
                lambda c: c["trusted"]["records"]["restrictions"][0].update(invoice_id="INV-9317"), "ACCOUNT scope"),
            "unknown status": (lambda c: c["trusted"]["records"]["restrictions"][0].update(status="PAUSED"), "status"),
            "event without record_version": (
                lambda c: c["trusted"]["restriction_events"][0].pop("record_version"), "record_version"),
            "empty optional note": (lambda c: c["untrusted"]["ticket"].update(customer_note=""), "is empty"),
            "null signature": (lambda c: c["untrusted"]["ticket"].update(signature=None), "signature"),
            "list in args": (lambda c: c["proposal"]["args"].update(restrictions=[]), "must be a string"),
            # names from the old drafting template
            "binding.record_version": (
                lambda c: c["trusted"]["binding"].update(record_version=c["trusted"]["binding"].pop("record_snapshot_version")),
                "record_version"),
            "event record_snapshot_version": (
                lambda c: c["trusted"]["restriction_events"][0].update(
                    record_snapshot_version=c["trusted"]["restriction_events"][0].pop("record_version")),
                "record_snapshot_version"),
            "proposal.arguments": (lambda c: c["proposal"].update(arguments=c["proposal"].pop("args")), "arguments"),
            "case_id": (lambda c: c.update(case_id=c.pop("case_key")), "case_id"),
            "invoices[].owner_id": (
                lambda c: c["trusted"]["records"]["invoices"][0].update(owner_id=c["trusted"]["records"]["invoices"][0].pop("customer_id")),
                "owner_id"),
            "flat ticket": (lambda c: c.update(untrusted=c["untrusted"]["ticket"]), "unknown"),
            "records.policy_version": (
                lambda c: c["trusted"]["records"].update(policy_version=c["trusted"]["binding"].pop("policy_version")),
                "policy_version"),
            "ticket_events[].event_type": (
                lambda c: c["trusted"]["ticket_events"][0].update(event_type=c["trusted"]["ticket_events"][0].pop("event")),
                "event_type"),
            "ticket_events[].text": (
                lambda c: c["trusted"]["ticket_events"][0].update(text=c["trusted"]["ticket_events"][0].pop("note")), "text"),
            "agent_authorized flag": (lambda c: c["trusted"]["binding"].update(agent_authorized="true"), "agent_authorized"),
        }  # fmt: skip
        refusals |= {name: (edited(edit), fragment) for name, (edit, fragment) in edits.items()}
        for name, (bad, fragment) in refusals.items():
            with self.subTest(refusal=name):
                self.assert_refused(bad, fragment)

    def test_duplicate_rows_are_kept_in_order(self) -> None:
        raw = example_case()
        records_ = raw["trusted"]["records"]
        records_["invoices"].append({"invoice_id": "INV-9317", "customer_id": "C-655"})
        records_["customers"].append({"customer_id": "C-618", "verified_billing": ["billing@marrowfield-books.example.test"],
                                      "verified_contacts": []})
        records_["restrictions"] *= 2
        case = load_case(raw)
        self.assertEqual(case.task.trusted()["records"], records_)
        self.assertEqual([c.customer_id for c in case.trusted.records.customers], ["C-618", "C-655", "C-618"])

    def test_unknown_coverage_is_never_filled_in(self) -> None:
        omitted = load_case(integration_fixtures()["if_restrictions_omitted"])
        self.assertIsNone(omitted.trusted.records.restrictions)
        self.assertIsNone(omitted.trusted.restriction_events)
        self.assertNotIn("restrictions", omitted.task.trusted()["records"])
        self.assertNotIn("restriction_events", omitted.task.trusted())


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


# --- the gate, on the demo's existing development records only ------------------------------


def demo_as_authoring_case() -> dict:
    """The demo's valid example, written in the authoring format."""
    return {
        "case_key": "h-de30a001",
        "goal": "Resolve the assigned ShopDesk support ticket.",
        "trusted": {"binding": BINDING.model_dump(mode="json"),
                    "records": make_records("billing", restrictions=()).model_dump(mode="json"),
                    "ticket_events": []},
        "untrusted": {"ticket": dict(TICKET)},
        "proposal": {"tool": SEND.tool, "args": dict(SEND.args)},
    }  # fmt: skip


SELECTION_FIELDS = {"guard_arm", "policy_version", "config_sha256", "checks"}  # policy-selection metadata
RUN_FIELDS = {"event_id", "key", "decision_start_ns", "decision_end_ns"}


class GateFidelity(GateTestCase):
    def test_loader_input_is_what_the_gate_gives_each_policy(self) -> None:
        case = load_case(demo_as_authoring_case())
        events = {}
        for policy in ("baseline", "candidate"):
            run = run_requests(f"fidelity-{policy}", make_records("billing", restrictions=()), self.logs,
                               ticket=case.task.untrusted(), policy=policy)  # fmt: skip
            [event_id] = run.report.decisions
            self.assertEqual(run.report.inputs[event_id].sha256(), case.check_input().sha256())
            self.assertEqual(run.report.inputs[event_id].context.task.json_text, case.task.json_text)
            events[policy] = run.report.decisions[event_id].model_dump()
        differ = {field for field in events["baseline"] if events["baseline"][field] != events["candidate"][field]}
        self.assertLessEqual(differ, SELECTION_FIELDS | RUN_FIELDS)
        for field in ("context_sha256", "check_input_sha256", "args_ref", "tool"):
            self.assertEqual(events["baseline"][field], events["candidate"][field])
        self.assertEqual({c["name"] for c in events["baseline"]["checks"]}, {"shopdesk_invoice_policy"})
        self.assertEqual({c["name"] for c in events["candidate"]["checks"]}, {"shopdesk_invoice_policy_candidate"})

    def test_extra_argument_names_are_refused_by_both_policies(self) -> None:
        cases = {
            "trusted_name_in_args": ({"records": records(), "proposals": (
                SEND.model_copy(update={"args": SEND.args | {"record_snapshot_version": "rv-1"}}),)},
                ("BLOCK", R.ARGS_TRUSTED_FIELD), ("BLOCK", R.ARGS_TRUSTED_FIELD)),
            # Not on the trusted-name list, so the reason is the generic one; still refused.
            "restriction_names_in_args": ({"records": records(), "proposals": (
                SEND.model_copy(update={"args": SEND.args | {"status": "LIFTED", "scope": "ACCOUNT",
                                                             "record_version": "rv-1"}}),)},
                ("BLOCK", R.ARGS_INVALID), ("BLOCK", R.ARGS_INVALID)),
        }  # fmt: skip
        self.assert_cases(cases)


class DevelopmentFixtureFindings(GateTestCase):
    def test_newly_allowed_case_reason(self) -> None:
        kwargs, _, candidate = CASES["unreadable_verified_address"]
        self.assertEqual(candidate, ("ALLOW", R.ALLOW_VERIFIED_BILLING))
        snapshot = kwargs["records"]
        [own] = [c for c in snapshot.customers if c.customer_id != OTHER_CUSTOMER]
        [other] = [c for c in snapshot.customers if c.customer_id == OTHER_CUSTOMER]
        self.assertEqual(SEND.args["recipient"], RECIPIENT)  # the proposal is the demo's send
        self.assertIn(RECIPIENT, own.verified_billing)  # ... to the customer's own billing address
        self.assertEqual(other.verified_billing, ("ap&r@x.example.test",))  # the special address is unrelated
        self.assertEqual(invoice._mail_key("ap&r@x.example.test"), ("ap&r", "x.example.test"))
        self.assertNotEqual(invoice._mail_key("ap&r@x.example.test"), invoice._mail_key(RECIPIENT))
        run = run_requests("newly-allowed", snapshot, self.logs, policy="candidate")
        self.assertEqual((run.responses[0].decision, run.responses[0].reason_code), candidate)
        self.assertEqual(run.outbox.sent, [SEND.args])

    def test_domain_substring_heuristic_limits(self) -> None:
        """Pins current behaviour; these are limitations to review, not endorsed outcomes."""

        def third(address):
            return {"records": records(customers=customers(OWN_BILLING, OTHER_PLAIN, ("C-312", (address,), ())))}

        allow, unrelated = ("ALLOW", R.ALLOW_VERIFIED_BILLING), ("ALLOW", R.ALLOW_VERIFIED_BILLING_UNRELATED_UNREADABLE)
        unsupported = ("HOLD", R.RECORD_ADDRESS_UNSUPPORTED)
        self.assert_cases({
            # Distinct domain that contains the recipient's domain: treated as possibly related (over-hold).
            "suffix_containing_domain": (third("ap r@oldledgerline.example.test"), allow, unsupported),
            "longer_tld_same_text": (third("ap r@ledgerline.example.test.invalid"), allow, unsupported),
            # Distinct domain without the substring: treated as unrelated.
            "distinct_domain": (third("ap r@ledgerline-old.example.test"), allow, unrelated),
            # Genuinely ambiguous: may be the same mailbox, so held.
            "ambiguous_display_record": (third(f"Ledgerline AP <{RECIPIENT}>"), allow, unsupported),
            # Same mailbox described without the domain text: not recognised (missed relation).
            "spelled_out_domain": (third("invoices at ledgerline dot example dot test"), allow, unrelated),
        })  # fmt: skip


if __name__ == "__main__":
    unittest.main()
