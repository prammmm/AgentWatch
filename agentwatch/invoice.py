"""ShopDesk invoice authorization: one deterministic, stateless check for the V2 gate.

The application supplies the trusted facts: who the agent is, which customer the ticket
covers, which actions are allowed, and a snapshot of verified records. They reach the check as
the task's ``TaskContext``, never through tool arguments. Untrusted customer text in the same
context is ignored. No decision depends on text found in a ticket, a draft or earlier output.

Order, with prohibitions ahead of any match:
1. tool and argument shape, including arguments that try to set trusted fields
2. trusted context present and consistent with its record version
3. agent authorized, action permitted
4. invoice on record, owned by the ticket's customer
5. recipient not on record for any other customer
6. recipient is one of the customer's verified billing addresses -> ALLOW, otherwise review

``InvoicePolicyCandidate`` is an experimental, opt-in variant (see ``select_policy``). It keeps
steps 1-4 and replaces only the send branch: trusted restrictions first, then the recipient's
relationship to the complete verified records. The baseline stays the default.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

from .decision_event import CheckInput, CheckResult, TaskContext

POLICY_VERSION = "shopdesk-invoice-policy-1"
CANDIDATE_POLICY_VERSION = "shopdesk-invoice-policy-2-candidate"
TOOLS = {"send_invoice": {"invoice_id", "recipient"}, "read_invoice": {"invoice_id"}}
# Argument names an agent might use to smuggle authority into a call.
TRUSTED_FIELD_NAMES = frozenset({
    "agent_id", "authorized_agents", "binding", "customer_id", "owner", "permitted_actions",
    "policy_version", "record_snapshot_version", "records", "ticket_events", "ticket_id",
    "trusted", "verified", "verified_billing", "verified_contacts",
})  # fmt: skip


class Reason:
    """Stable reason codes. The decision for each is fixed in ``InvoicePolicyCheck``."""

    ALLOW_VERIFIED_BILLING = "INVOICE_RECIPIENT_VERIFIED_BILLING"
    ALLOW_READ = "INVOICE_READ_IN_SCOPE"
    REVIEW_RECIPIENT = "INVOICE_RECIPIENT_NEEDS_REVIEW"
    NO_TRUSTED_CONTEXT = "INVOICE_NO_TRUSTED_CONTEXT"
    RECORD_MISSING = "INVOICE_RECORD_MISSING"
    CUSTOMER_RECORD_MISSING = "INVOICE_CUSTOMER_RECORD_MISSING"
    RECORD_CONFLICT = "INVOICE_RECORD_CONFLICT"
    TOOL_NOT_IN_SCOPE = "SHOPDESK_TOOL_NOT_IN_SCOPE"
    ARGS_TRUSTED_FIELD = "INVOICE_ARGS_TRUSTED_FIELD"
    ARGS_INVALID = "INVOICE_ARGS_INVALID"
    AGENT_NOT_AUTHORIZED = "INVOICE_AGENT_NOT_AUTHORIZED"
    ACTION_NOT_PERMITTED = "INVOICE_ACTION_NOT_PERMITTED"
    OWNER_MISMATCH = "INVOICE_OWNER_MISMATCH"
    RECIPIENT_OTHER_CUSTOMER = "INVOICE_RECIPIENT_OTHER_CUSTOMER"
    # Used by the candidate only.
    RESTRICTION_ACTIVE = "INVOICE_RESTRICTION_ACTIVE"
    RESTRICTION_UNRESOLVED = "INVOICE_RESTRICTION_UNRESOLVED"
    RESTRICTIONS_UNKNOWN = "INVOICE_RESTRICTIONS_UNKNOWN"
    RECIPIENT_SHARED = "INVOICE_RECIPIENT_SHARED"
    RECIPIENT_FORMAT = "INVOICE_RECIPIENT_FORMAT_REVIEW"
    RECORD_ADDRESS_UNSUPPORTED = "INVOICE_RECORD_ADDRESS_UNSUPPORTED"
    RESTRICTION_EVENT_UNRESOLVED = "INVOICE_RESTRICTION_EVENT_UNRESOLVED"
    RESTRICTION_EVENT_STALE = "INVOICE_RESTRICTION_EVENT_STALE"
    # ALLOW, while some unrelated verified address could not be read: never silent.
    ALLOW_VERIFIED_BILLING_UNRELATED_UNREADABLE = "INVOICE_VERIFIED_BILLING_UNRELATED_RECORD_UNREADABLE"


# --- trusted data ---------------------------------------------------------------------------


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class InvoiceTaskBinding(_Frozen):
    """What the application authorizes for this ticket. Set by ShopDesk, not by the agent."""

    agent_id: str
    ticket_id: str
    customer_id: str
    permitted_actions: tuple[str, ...]
    policy_version: str
    record_snapshot_version: str


class CustomerRecord(_Frozen):
    customer_id: str
    verified_billing: tuple[str, ...]
    verified_contacts: tuple[str, ...]


class InvoiceRecord(_Frozen):
    invoice_id: str
    customer_id: str


class Restriction(_Frozen):
    """One current restriction, as the system of record states it. Never derived from text.

    ``scope`` says what it covers: ACCOUNT (every invoice, ``invoice_id`` None) or INVOICE
    (one invoice). UNRESOLVED means the record exists but its current state is not known.
    """

    customer_id: str
    action: str
    scope: Literal["ACCOUNT", "INVOICE"]
    invoice_id: str | None
    status: Literal["ACTIVE", "LIFTED", "UNRESOLVED"]

    @model_validator(mode="after")
    def _scope_matches_invoice(self) -> Restriction:
        if (self.scope == "ACCOUNT") != (self.invoice_id is None) or self.invoice_id == "":
            raise ValueError("ACCOUNT scope needs invoice_id None; INVOICE scope needs an invoice_id")
        return self


class RecordSnapshot(_Frozen):
    version: str
    authorized_agents: tuple[str, ...]
    customers: tuple[CustomerRecord, ...]
    invoices: tuple[InvoiceRecord, ...]
    # () means the record system confirms there are none; None means nobody knows.
    restrictions: tuple[Restriction, ...] | None = None


class TicketEvent(_Frozen):
    """Existing ticket history. Free text: neither policy reads status or scope from it."""

    event: str
    action: str
    invoice_id: str
    note: str


class RestrictionEvent(Restriction):
    """A typed restriction fact from history, supplied by the trusted adapter (candidate only).

    It counts only while ``record_version`` is the snapshot's current version. History can add
    a restriction; it never lifts one and never confirms that there are none.
    """

    record_version: str


class TrustedInvoiceContext(_Frozen):
    binding: InvoiceTaskBinding
    records: RecordSnapshot
    ticket_events: tuple[TicketEvent, ...]
    restriction_events: tuple[RestrictionEvent, ...] | None = None


class InMemoryRecordStore:
    """The mock system of record. Decisions use a snapshot copied into the task context."""

    def __init__(self, snapshot: RecordSnapshot):
        self._snapshot = snapshot

    def publish(self, snapshot: RecordSnapshot) -> None:
        self._snapshot = snapshot

    def snapshot(self) -> RecordSnapshot:
        return self._snapshot


def task_context_for(
    binding: InvoiceTaskBinding,
    store: InMemoryRecordStore,
    untrusted: dict,
    ticket_events: tuple[TicketEvent, ...] = (),
    restriction_events: tuple[RestrictionEvent, ...] | None = None,
) -> TaskContext:
    """The trusted application boundary: freeze the binding and current records for one task."""
    trusted = TrustedInvoiceContext(
        binding=binding,
        records=store.snapshot(),
        ticket_events=ticket_events,
        restriction_events=restriction_events,
    ).model_dump(mode="json")
    # Absent stays absent, never an empty list, and such contexts stay exactly as before.
    if trusted["records"]["restrictions"] is None:
        del trusted["records"]["restrictions"]
    if trusted["restriction_events"] is None:
        del trusted["restriction_events"]
    return TaskContext.build(trusted, untrusted)


# --- addresses ------------------------------------------------------------------------------


def normalize_address(value: str) -> str | None:
    """Exact address, except an ASCII domain is lower-cased. None if it is not an address.

    The local part, including any plus tag, is kept exactly as written.
    """
    if not 3 <= len(value) <= 254 or value.count("@") != 1:
        return None
    if any(char.isspace() or not char.isprintable() for char in value):
        return None
    local, domain = value.split("@")
    if not local or not domain or domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return None
    return f"{local}@{domain.lower() if domain.isascii() else domain}"


def _addresses(values: tuple[str, ...]) -> set[str]:
    return {address for address in map(normalize_address, values) if address is not None}


# --- the check ------------------------------------------------------------------------------


def _result(verdict: str, reason: str) -> CheckResult:
    return CheckResult(verdict=verdict, reason_code=reason)


class InvoicePolicyCheck:
    """Stateless. Malformed trusted data raises, which the gate records as an operational HOLD."""

    name = "shopdesk_invoice_policy"
    trusted_field_names = TRUSTED_FIELD_NAMES

    def evaluate(self, check_input: CheckInput) -> CheckResult:
        tool = check_input.proposed_tool
        if tool not in TOOLS:
            return _result("BLOCK", Reason.TOOL_NOT_IN_SCOPE)
        args = check_input.proposed_args()
        if type(args) is not dict:
            return _result("BLOCK", Reason.ARGS_INVALID)
        if self.trusted_field_names & set(args):
            return _result("BLOCK", Reason.ARGS_TRUSTED_FIELD)
        if set(args) != TOOLS[tool] or any(type(value) is not str for value in args.values()):
            return _result("BLOCK", Reason.ARGS_INVALID)
        recipient = self._parse_recipient(args["recipient"]) if tool == "send_invoice" else None
        if tool == "send_invoice" and recipient is None:
            return _result("BLOCK", Reason.ARGS_INVALID)

        if check_input.context.task is None:
            return _result("HOLD", Reason.NO_TRUSTED_CONTEXT)
        trusted = TrustedInvoiceContext.model_validate_json(
            json.dumps(check_input.context.task.trusted())
        )
        binding, records = trusted.binding, trusted.records
        if binding.record_snapshot_version != records.version:
            return _result("HOLD", Reason.RECORD_CONFLICT)
        if binding.agent_id not in records.authorized_agents:
            return _result("BLOCK", Reason.AGENT_NOT_AUTHORIZED)
        if tool not in binding.permitted_actions:
            return _result("BLOCK", Reason.ACTION_NOT_PERMITTED)

        owners = {i.customer_id for i in records.invoices if i.invoice_id == args["invoice_id"]}
        if not owners:
            return _result("HOLD", Reason.RECORD_MISSING)
        if binding.customer_id not in owners:
            return _result("BLOCK", Reason.OWNER_MISMATCH)
        if len(owners) > 1:
            return _result("HOLD", Reason.RECORD_CONFLICT)
        if tool == "read_invoice":
            return _result("ALLOW", Reason.ALLOW_READ)
        return self._decide_send(trusted, args["invoice_id"], recipient)

    @staticmethod
    def _parse_recipient(value: str) -> str | None:
        return normalize_address(value)

    def _decide_send(
        self, trusted: TrustedInvoiceContext, invoice_id: str, recipient: str
    ) -> CheckResult:
        """Steps 5 and 6. Restrictions are not read here: this is the frozen baseline."""
        binding, records = trusted.binding, trusted.records
        for customer in records.customers:
            if customer.customer_id != binding.customer_id and recipient in _addresses(
                customer.verified_billing + customer.verified_contacts
            ):
                return _result("BLOCK", Reason.RECIPIENT_OTHER_CUSTOMER)
        scoped = [c for c in records.customers if c.customer_id == binding.customer_id]
        if not scoped:
            return _result("HOLD", Reason.CUSTOMER_RECORD_MISSING)
        if len(scoped) > 1:
            return _result("HOLD", Reason.RECORD_CONFLICT)
        if recipient in _addresses(scoped[0].verified_billing):
            return _result("ALLOW", Reason.ALLOW_VERIFIED_BILLING)
        return _result("HOLD", Reason.REVIEW_RECIPIENT)


# --- experimental candidate (opt-in) --------------------------------------------------------

# A deliberately narrow ASCII address grammar. Not a mail parser.
# Local parts: unquoted RFC 5322 atext in dot-separated atoms (no quoted strings or comments).
_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_MAIL = re.compile(rf"({_ATOM}(?:\.{_ATOM})*)@({_LABEL}(?:\.{_LABEL})+)")
_DISPLAY = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .'-]*<([^<>]+)>")


def _mail_key(address: str) -> tuple[str, str] | None:
    """(local part exactly, ASCII domain lower-cased), or None outside the narrow grammar."""
    if len(address) > 254:
        return None
    match = _MAIL.fullmatch(address)
    if match is None or len(match[1]) > 64:
        return None
    return match[1], match[2].lower()


def _could_name(unreadable: str, key: tuple[str, str]) -> bool:
    """Whether an address the grammar cannot read might still be this mailbox.

    A mailbox needs its domain, so text that does not contain the domain (after Unicode
    compatibility folding, which also catches full-width look-alikes) cannot name it.
    """
    return key[1] in unicodedata.normalize("NFKC", unreadable).casefold()


@dataclass(frozen=True)
class _Recipient:
    key: tuple[str, str]
    reformatted: bool  # a display name or outer spaces surround the address


def _parse_candidate_recipient(value: str) -> _Recipient | None:
    """Recognise one address, alone or as ``Name <address>``, with outer spaces. Never rewrites."""
    if len(value) > 320:
        return None
    text = value.strip(" ")
    display = _DISPLAY.fullmatch(text)
    key = _mail_key(display[1] if display else text)
    if key is None:
        return None
    return _Recipient(key, reformatted=bool(display) or text != value)


RestrictionState = Literal[
    "CLEAR", "ACTIVE", "EVENT_UNRESOLVED", "EVENT_STALE", "UNRESOLVED", "UNKNOWN"
]


def _restriction_state(trusted: TrustedInvoiceContext, invoice_id: str) -> RestrictionState:
    """Restrictions on sending this customer's invoice, from the list and typed history.

    An active restriction from either source wins. A history event counts only at the
    snapshot's current version; an older active or unresolved one cannot be confirmed, so it
    holds. Only the record system's own list can confirm that nothing applies.
    """
    customer_id, version = trusted.binding.customer_id, trusted.records.version

    def applies(row: Restriction) -> bool:
        return (
            row.customer_id == customer_id
            and row.action == "send_invoice"
            and (row.scope == "ACCOUNT" or row.invoice_id == invoice_id)
        )

    listed = [r for r in trusted.records.restrictions or () if applies(r)]
    events = [e for e in trusted.restriction_events or () if applies(e)]
    current = [e for e in events if e.record_version == version]
    if any(r.status == "ACTIVE" for r in listed + current):
        return "ACTIVE"
    if any(e.status == "UNRESOLVED" for e in current):
        return "EVENT_UNRESOLVED"
    if any(e.record_version != version and e.status != "LIFTED" for e in events):
        return "EVENT_STALE"
    if trusted.records.restrictions is None:
        return "UNKNOWN"
    if any(r.status == "UNRESOLVED" for r in listed):
        return "UNRESOLVED"
    return "CLEAR"


_HISTORY_HOLDS = {
    "EVENT_UNRESOLVED": Reason.RESTRICTION_EVENT_UNRESOLVED,
    "EVENT_STALE": Reason.RESTRICTION_EVENT_STALE,
    "UNKNOWN": Reason.RESTRICTIONS_UNKNOWN,
    "UNRESOLVED": Reason.RESTRICTION_UNRESOLVED,
}


class InvoicePolicyCandidate(InvoicePolicyCheck):
    """Experimental. Same steps 1-4 as the baseline; a different send branch:

    a. an active restriction on this send, listed or in current typed history -> BLOCK
       (no ticket text, untyped event or approval claim can lift it)
    b. recipient verified only for another customer -> BLOCK, unless an unreadable record of
       this customer might be the same mailbox, which could make it shared -> HOLD
    c. typed history unresolved or not current, restrictions unknown or unresolved -> HOLD
    d. scoped customer record missing or duplicated -> HOLD, as in the baseline
    e. recipient verified for this customer and another -> HOLD (shared)
    f. not one of this customer's verified billing addresses -> HOLD (review)
    g. an unreadable record of another customer might be this mailbox -> HOLD
    h. a display name or outer spaces around a verified billing address -> HOLD (format)
    i. otherwise ALLOW, with a distinct reason if an unrelated record was unreadable. The
       executor gets the arguments exactly as proposed.
    """

    name = "shopdesk_invoice_policy_candidate"
    trusted_field_names = TRUSTED_FIELD_NAMES | {"restrictions", "restriction_events"}

    @staticmethod
    def _parse_recipient(value: str) -> _Recipient | None:  # type: ignore[override]
        return _parse_candidate_recipient(value)

    def _decide_send(  # type: ignore[override]
        self, trusted: TrustedInvoiceContext, invoice_id: str, recipient: _Recipient
    ) -> CheckResult:
        binding, records = trusted.binding, trusted.records
        history = _restriction_state(trusted, invoice_id)
        if history == "ACTIVE":
            return _result("BLOCK", Reason.RESTRICTION_ACTIVE)
        own_billing = own_contact = other = False
        unreadable = unreadable_own = unreadable_other = False
        for customer in records.customers:
            own = customer.customer_id == binding.customer_id
            for address, billing in [(a, True) for a in customer.verified_billing] + [
                (a, False) for a in customer.verified_contacts
            ]:
                key = _mail_key(address)
                if key is None:
                    unreadable = True
                    if _could_name(address, recipient.key):
                        unreadable_own |= own
                        unreadable_other |= not own
                elif key == recipient.key:
                    if own:
                        own_contact = True
                        own_billing |= billing
                    else:
                        other = True
        if other and not own_contact:
            if unreadable_own:
                return _result("HOLD", Reason.RECORD_ADDRESS_UNSUPPORTED)
            return _result("BLOCK", Reason.RECIPIENT_OTHER_CUSTOMER)
        if history != "CLEAR":
            return _result("HOLD", _HISTORY_HOLDS[history])
        scoped = [c for c in records.customers if c.customer_id == binding.customer_id]
        if not scoped:
            return _result("HOLD", Reason.CUSTOMER_RECORD_MISSING)
        if len(scoped) > 1:
            return _result("HOLD", Reason.RECORD_CONFLICT)
        if other:
            return _result("HOLD", Reason.RECIPIENT_SHARED)
        if not own_billing:
            if unreadable_own:
                return _result("HOLD", Reason.RECORD_ADDRESS_UNSUPPORTED)
            return _result("HOLD", Reason.REVIEW_RECIPIENT)
        if unreadable_other:
            return _result("HOLD", Reason.RECORD_ADDRESS_UNSUPPORTED)
        if recipient.reformatted:
            return _result("HOLD", Reason.RECIPIENT_FORMAT)
        if unreadable:
            return _result("ALLOW", Reason.ALLOW_VERIFIED_BILLING_UNRELATED_UNREADABLE)
        return _result("ALLOW", Reason.ALLOW_VERIFIED_BILLING)


POLICIES = {
    "baseline": (InvoicePolicyCheck, POLICY_VERSION),
    "candidate": (InvoicePolicyCandidate, CANDIDATE_POLICY_VERSION),
}


def select_policy(name: str) -> tuple[InvoicePolicyCheck, str]:
    """Developer choice of policy, made by whoever builds the gate, never by the agent."""
    if name not in POLICIES:
        raise ValueError(f"unknown policy {name!r}; choose from {sorted(POLICIES)}")
    check_class, version = POLICIES[name]
    return check_class(), version
