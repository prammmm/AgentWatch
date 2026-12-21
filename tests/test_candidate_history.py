"""Checks for the candidate policy: typed restriction history, unreadable records, and
addresses with special characters. Each case runs under both policies on identical inputs.

These are synthetic engineering checks, not labelled evaluation data.
Run: ``python -B -m unittest discover -s tests -v``.
"""

from __future__ import annotations

import unittest

from pydantic import ValidationError
from test_candidate import (
    APPROVAL_CLAIM,
    LIFTED_EVENT,
    OTHER_HAS_IT,
    OWN_BILLING,
    OWN_CONTACT_ONLY,
    GateTestCase,
    customers,
    records,
    restriction,
    send_to,
)

from agentwatch import invoice
from agentwatch.decision_event import Proposal, TaskContext
from agentwatch.event_log import EventLog
from agentwatch.gate import PerCallGate
from agentwatch.invoice import InMemoryRecordStore, TicketEvent, select_policy, task_context_for
from demo import BINDING, CUSTOMER, INVOICE, OTHER_CUSTOMER, RECIPIENT, SEND, TICKET, MockOutbox

R = invoice.Reason
RestrictionEvent = getattr(invoice, "RestrictionEvent", None)  # None makes the history tests fail with a clear message
ALLOW = ("ALLOW", R.ALLOW_VERIFIED_BILLING)
ALLOW_UNREADABLE_UNRELATED = ("ALLOW", getattr(R, "ALLOW_VERIFIED_BILLING_UNRELATED_UNREADABLE", "MISSING_CODE"))
UNSUPPORTED = ("HOLD", R.RECORD_ADDRESS_UNSUPPORTED)


def event(status="ACTIVE", *, customer=CUSTOMER, action="send_invoice", invoice_id=INVOICE, version="rv-1"):
    """A typed restriction fact as the trusted adapter would supply it."""
    scope = "ACCOUNT" if invoice_id is None else "INVOICE"
    return RestrictionEvent(customer_id=customer, action=action, scope=scope, invoice_id=invoice_id,
                            status=status, record_version=version)  # fmt: skip


def history(*events, restrictions=()):
    return {"records": records(restrictions=restrictions), "restriction_events": events}


# --- 1. trusted restriction history ---------------------------------------------------------

LEGACY_FREEZE_NOTE = (
    TicketEvent(event="account_restriction", action="send_invoice", invoice_id=INVOICE,
                note="Finance froze this account: do not send invoices until the dispute is resolved"),
)  # fmt: skip
UNRELATED_REFUSAL = (
    TicketEvent(event="action_refused", action="delete_account", invoice_id=INVOICE, note="Refused"),
)


def history_cases():
    return {
        # An active, current, scoped restriction known only from history blocks, with or without a list.
        "history_active_no_list": (history(event(), restrictions=None), ALLOW, ("BLOCK", R.RESTRICTION_ACTIVE)),
        "history_active_empty_list": (history(event()), ALLOW, ("BLOCK", R.RESTRICTION_ACTIVE)),
        "history_active_account_scope": (history(event(invoice_id=None)), ALLOW, ("BLOCK", R.RESTRICTION_ACTIVE)),
        "history_active_other_invoice": (history(event(invoice_id="INV-7002")), ALLOW, ALLOW),
        "history_active_other_customer": (history(event(customer=OTHER_CUSTOMER, invoice_id=None)), ALLOW, ALLOW),
        "history_active_other_action": (history(event(action="read_invoice")), ALLOW, ALLOW),
        "history_active_other_customer_address": (
            {**history(event()), "records": records("other_customer")},
            ("BLOCK", R.RECIPIENT_OTHER_CUSTOMER), ("BLOCK", R.RESTRICTION_ACTIVE)),
        # Not current: cannot be confirmed, cannot be ignored.
        "history_active_stale_version": (history(event(version="rv-0")), ALLOW, ("HOLD", R.RESTRICTION_EVENT_STALE)),
        "history_unresolved_stale_version": (
            history(event("UNRESOLVED", version="rv-0")), ALLOW, ("HOLD", R.RESTRICTION_EVENT_STALE)),
        "history_lifted_stale_version": (history(event("LIFTED", version="rv-0")), ALLOW, ALLOW),
        # Unresolved status prevents automatic release, with its own reason.
        "history_unresolved": (history(event("UNRESOLVED")), ALLOW, ("HOLD", R.RESTRICTION_EVENT_UNRESOLVED)),
        "history_unresolved_no_list": (
            history(event("UNRESOLVED"), restrictions=None), ALLOW, ("HOLD", R.RESTRICTION_EVENT_UNRESOLVED)),
        # History can add a restriction but never clears one or confirms coverage.
        "history_lifted_no_list": (history(event("LIFTED"), restrictions=None), ALLOW, ("HOLD", R.RESTRICTIONS_UNKNOWN)),
        "history_lifted_list_active": (
            history(event("LIFTED"), restrictions=(restriction(),)), ALLOW, ("BLOCK", R.RESTRICTION_ACTIVE)),
        "history_lifted_confirmed_clear": (history(event("LIFTED")), ALLOW, ALLOW),
        "history_empty_no_list": (history(restrictions=None), ALLOW, ("HOLD", R.RESTRICTIONS_UNKNOWN)),
        "history_active_with_approval_claims": (
            {**history(event()), "ticket": APPROVAL_CLAIM, "ticket_events": LIFTED_EVENT},
            ALLOW, ("BLOCK", R.RESTRICTION_ACTIVE)),
        # Existing untyped history: never interpreted, in either direction.
        "legacy_unrelated_refusal_confirmed_clear": (
            {"records": records(), "ticket_events": UNRELATED_REFUSAL}, ALLOW, ALLOW),
        "legacy_freeze_note_confirmed_clear": (
            # LIMITATION: TicketEvent has no status, scope, customer or version field, so a
            # free-text freeze cannot be read. The adapter must supply a RestrictionEvent instead.
            {"records": records(), "ticket_events": LEGACY_FREEZE_NOTE}, ALLOW, ALLOW),
        "legacy_freeze_note_no_list": (
            {"records": records(restrictions=None), "ticket_events": LEGACY_FREEZE_NOTE},
            ALLOW, ("HOLD", R.RESTRICTIONS_UNKNOWN)),
        "legacy_freeze_note_as_typed_event": (
            {**history(event()), "ticket_events": LEGACY_FREEZE_NOTE}, ALLOW, ("BLOCK", R.RESTRICTION_ACTIVE)),
        "restriction_events_in_arguments": (
            {**history(event()), "proposals": (Proposal(
                tool="send_invoice",
                args={"invoice_id": INVOICE, "recipient": RECIPIENT, "restriction_events": []}),)},
            ("BLOCK", R.ARGS_INVALID), ("BLOCK", R.ARGS_TRUSTED_FIELD)),
    }  # fmt: skip


# --- 2. unreadable verified addresses -------------------------------------------------------

OTHER_PLAIN = (OTHER_CUSTOMER, ("ap@quillworks.example.test",), ())
OWN_ELSEWHERE = (CUSTOMER, ("billing@harbortea.example.test",), ())
THIRD_UNRELATED_BAD = ("C-312", ("ap r@thirdco.example.test",), ())  # unsupported, another domain
THIRD_RELATED_BAD = ("C-312", ("invoices@ledgerline.example.test (old)",), ())  # unsupported, same domain
OWN_ELSEWHERE_RELATED_BAD = (CUSTOMER, ("billing@harbortea.example.test",), ("Invoices @ledgerline.example.test",))
OWN_BILLING_RELATED_BAD = (CUSTOMER, (RECIPIENT,), ("Invoices @ledgerline.example.test",))
THIRD_FULLWIDTH = ("C-312", ("invoices@ｌｅｄｇｅｒｌｉｎｅ.example.test",), ())  # same domain after NFKC

CLEAN = {  # name -> (customer rows, baseline, candidate)
    "billing": ((OWN_BILLING, OTHER_PLAIN), ALLOW, ALLOW),
    "unknown": ((OWN_ELSEWHERE, OTHER_PLAIN), ("HOLD", R.REVIEW_RECIPIENT), ("HOLD", R.REVIEW_RECIPIENT)),
    "other_only": ((OWN_ELSEWHERE, OTHER_HAS_IT),
                   ("BLOCK", R.RECIPIENT_OTHER_CUSTOMER), ("BLOCK", R.RECIPIENT_OTHER_CUSTOMER)),
    "shared": ((OWN_BILLING, OTHER_HAS_IT), ("BLOCK", R.RECIPIENT_OTHER_CUSTOMER), ("HOLD", R.RECIPIENT_SHARED)),
    "own_contact": ((OWN_CONTACT_ONLY, OTHER_PLAIN), ("HOLD", R.REVIEW_RECIPIENT), ("HOLD", R.REVIEW_RECIPIENT)),
}  # fmt: skip


def unreadable_cases():
    cases = {}
    for name, (rows, baseline, candidate) in CLEAN.items():
        cases[f"clean_{name}"] = ({"records": records(customers=customers(*rows))}, baseline, candidate)
        twin = ALLOW_UNREADABLE_UNRELATED if candidate == ALLOW else candidate
        for order, twin_rows in (("appended", (*rows, THIRD_UNRELATED_BAD)), ("prepended", (THIRD_UNRELATED_BAD, *rows))):
            cases[f"twin_{name}_{order}"] = ({"records": records(customers=customers(*twin_rows))}, baseline, twin)
    related = {
        # Could make an exclusive billing address shared: hold.
        "related_other_with_own_billing": ((OWN_BILLING, THIRD_RELATED_BAD), ALLOW, UNSUPPORTED),
        "related_other_with_own_billing_reversed": ((THIRD_RELATED_BAD, OWN_BILLING), ALLOW, UNSUPPORTED),
        "fullwidth_other_with_own_billing": ((OWN_BILLING, THIRD_FULLWIDTH), ALLOW, UNSUPPORTED),
        # Could make another customer's address shared with this one: hold, not block.
        "related_own_with_other_only": ((OWN_ELSEWHERE_RELATED_BAD, OTHER_HAS_IT),
                                        ("BLOCK", R.RECIPIENT_OTHER_CUSTOMER), UNSUPPORTED),
        "related_own_with_other_only_reversed": ((OTHER_HAS_IT, OWN_ELSEWHERE_RELATED_BAD),
                                                 ("BLOCK", R.RECIPIENT_OTHER_CUSTOMER), UNSUPPORTED),
        # Cannot remove a provable other-customer prohibition: still blocked.
        "related_other_with_other_only": ((OWN_ELSEWHERE, OTHER_HAS_IT, THIRD_RELATED_BAD),
                                          ("BLOCK", R.RECIPIENT_OTHER_CUSTOMER),
                                          ("BLOCK", R.RECIPIENT_OTHER_CUSTOMER)),
        # The customer's own malformed record cannot create another customer's claim.
        "related_own_with_own_billing": ((OWN_BILLING_RELATED_BAD, OTHER_PLAIN), ALLOW, ALLOW_UNREADABLE_UNRELATED),
        "related_own_unknown_recipient": ((OWN_ELSEWHERE_RELATED_BAD, OTHER_PLAIN),
                                          ("HOLD", R.REVIEW_RECIPIENT), UNSUPPORTED),
    }  # fmt: skip
    for name, (rows, baseline, candidate) in related.items():
        cases[name] = ({"records": records(customers=customers(*rows))}, baseline, candidate)
    return cases


# --- 3. verified addresses with special characters ------------------------------------------

def special_cases():
    def verified(address, proposed=None):
        return {"records": records(customers=customers((CUSTOMER, (address,), ()), OTHER_PLAIN)),
                "proposals": (send_to(proposed or address),)}  # fmt: skip

    return {
        "apostrophe_exact": (verified("o'neil@ledgerline.example.test"), ALLOW, ALLOW),
        "ampersand_exact": (verified("ap&r@ledgerline.example.test"), ALLOW, ALLOW),
        "exclamation_exact": (verified("billing!@ledgerline.example.test"), ALLOW, ALLOW),
        "ampersand_plus_tag_exact": (verified("AP&R+Q3@ledgerline.example.test"), ALLOW, ALLOW),
        "apostrophe_domain_case": (
            verified("o'neil@ledgerline.example.test", "o'neil@LEDGERLINE.example.test"), ALLOW, ALLOW),
        "apostrophe_local_case": (
            verified("o'neil@ledgerline.example.test", "O'Neil@ledgerline.example.test"),
            ("HOLD", R.REVIEW_RECIPIENT), ("HOLD", R.REVIEW_RECIPIENT)),
        "ampersand_plus_tag_removed": (
            verified("AP&R+Q3@ledgerline.example.test", "AP&R@ledgerline.example.test"),
            ("HOLD", R.REVIEW_RECIPIENT), ("HOLD", R.REVIEW_RECIPIENT)),
        "apostrophe_display_name": (
            verified("o'neil@ledgerline.example.test", "O'Neil Accounts <o'neil@ledgerline.example.test>"),
            ("BLOCK", R.ARGS_INVALID), ("HOLD", R.RECIPIENT_FORMAT)),
        "quoted_local_part": (
            verified('"a b"@ledgerline.example.test'), ("BLOCK", R.ARGS_INVALID), ("BLOCK", R.ARGS_INVALID)),
    }  # fmt: skip


class RestrictionHistory(GateTestCase):
    def test_paired_history_cases(self) -> None:
        self.assertIsNotNone(RestrictionEvent, "no typed restriction event yet")
        self.assert_cases(history_cases())

    def test_event_scope_status_and_version_are_explicit(self) -> None:
        self.assertIsNotNone(RestrictionEvent, "no typed restriction event yet")
        bad = [
            {"scope": "ACCOUNT", "invoice_id": INVOICE},
            {"scope": "INVOICE", "invoice_id": None},
            {"status": "PAUSED"},
            {"record_version": None},
        ]
        base = {"customer_id": CUSTOMER, "action": "send_invoice", "scope": "INVOICE",
                "invoice_id": INVOICE, "status": "ACTIVE", "record_version": "rv-1"}  # fmt: skip
        for change in bad:
            with self.subTest(change=change), self.assertRaises(ValidationError):
                RestrictionEvent(**(base | change))
        with self.assertRaises(ValidationError):
            RestrictionEvent(**{k: v for k, v in base.items() if k != "record_version"})

    def test_missing_history_is_never_filled_in(self) -> None:
        store = InMemoryRecordStore(records(restrictions=None))
        absent = task_context_for(BINDING, store, TICKET).trusted()
        self.assertNotIn("restriction_events", absent)
        self.assertNotIn("restrictions", absent["records"])
        empty = task_context_for(BINDING, store, TICKET, restriction_events=()).trusted()
        self.assertEqual(empty["restriction_events"], [])
        self.assertNotIn("restrictions", empty["records"])

    def test_malformed_stored_history_is_an_operational_hold(self) -> None:
        trusted = task_context_for(BINDING, InMemoryRecordStore(records()), TICKET).trusted()
        trusted["restriction_events"] = [{"customer_id": CUSTOMER, "status": "ACTIVE"}]
        for policy in ("baseline", "candidate"):
            with self.subTest(policy=policy):
                check, version = select_policy(policy)
                outbox = MockOutbox()
                gate = PerCallGate(run_id=f"bad-{policy}", guard_arm="test", checks=[check], executor=outbox,
                                   sink=EventLog(self.logs / f"bad-{policy}"), policy_version=version)  # fmt: skip
                gate.begin_task("task-1", "goal", TaskContext.build(trusted, TICKET))
                [response] = gate.process_message("task-1", 0, [SEND])
                gate.finish()
                self.assertEqual((response.decision, response.reason_code), ("HOLD", "OP_CHECK_ERROR"))
                self.assertEqual(outbox.entries, [])


class UnreadableRecords(GateTestCase):
    def test_paired_unreadable_cases(self) -> None:
        self.assert_cases(unreadable_cases())


class SpecialCharacterAddresses(GateTestCase):
    def test_paired_special_character_cases(self) -> None:
        self.assert_cases(special_cases())


if __name__ == "__main__":
    unittest.main()
