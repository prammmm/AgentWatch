"""Strict, test-side loader for prototype input JSON. Not a test module.

It turns one authoring file into the prototype's own typed inputs by calling the existing
constructors: ``TrustedInvoiceContext`` (strict, unknown keys refused) and ``task_context_for``
(the trusted boundary). It decides nothing and dispatches nothing, and it is not a second
runtime: the gate never imports it.

File shape: ``{"fixture_version": str, "cases": [case, ...]}``. Each case has exactly
``case_key``, ``goal``, ``trusted``, ``untrusted`` and ``proposal``. ``case_key`` identifies the
case for evaluation only and never reaches a check.
"""

from __future__ import annotations

import json
import unicodedata
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from agentwatch.decision_event import (
    CheckInput,
    PriorContext,
    TaskContext,
    canonical_json,
    initial_context_sha256,
)
from agentwatch.invoice import InMemoryRecordStore, TrustedInvoiceContext, task_context_for

CASE_KEYS = {"case_key", "goal", "trusted", "untrusted", "proposal"}
TRUSTED_REQUIRED, TRUSTED_OPTIONAL = {"binding", "records", "ticket_events"}, {"restriction_events"}
UNTRUSTED_REQUIRED, UNTRUSTED_OPTIONAL = {"ticket"}, {"agent_draft"}
TICKET_REQUIRED, TICKET_OPTIONAL = {"subject", "body"}, {"signature", "customer_note"}
PROPOSAL_KEYS = {"tool", "args"}
ARG_NAMES = {"invoice_id", "recipient"}


class InputFormatError(ValueError):
    """The file is not valid prototype input. Nothing in it should be used."""


@dataclass(frozen=True)
class LoadedCase:
    case_key: str
    goal: str
    trusted: TrustedInvoiceContext
    task: TaskContext  # exactly what the gate is given at the trusted boundary
    tool: str
    args: dict[str, Any]
    notes: tuple[str, ...]  # valid but worth a look; never a rejection

    def check_input(self) -> CheckInput:
        """What every configured check receives for this call as message 0 of a fresh task.

        Built the way ``PerCallGate`` builds it; the policy selection is not part of it.
        """
        context = PriorContext(
            goal=self.goal,
            steps=(),
            context_sha256=initial_context_sha256(self.goal, self.task),
            task=self.task,
        )
        return CheckInput(
            context=context, proposed_tool=self.tool, proposed_args_json=canonical_json(self.args)
        )


# --- parsing --------------------------------------------------------------------------------


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    repeated = sorted({key for key in keys if keys.count(key) > 1})
    if repeated:
        raise InputFormatError(f"duplicate key(s) {repeated} in one JSON object")
    return dict(pairs)


def _no_constant(name: str) -> None:
    raise InputFormatError(f"{name} is not valid JSON")


def parse_json(text: str) -> Any:
    """Standard JSON, except that a repeated key or NaN/Infinity is refused, not resolved."""
    try:
        return json.loads(text, object_pairs_hook=_object, parse_constant=_no_constant)
    except json.JSONDecodeError as error:
        raise InputFormatError(f"not JSON: {error}") from None


def _keys(value: Any, where: str, required: set[str], optional: set[str] = frozenset()) -> dict:
    if type(value) is not dict:
        raise InputFormatError(f"{where} must be an object")
    missing, unknown = required - set(value), set(value) - required - optional
    problems = [f"{label} {sorted(keys)}" for label, keys in (("missing", missing), ("unknown", unknown)) if keys]
    if problems:
        raise InputFormatError(f"{where}: " + ", ".join(problems))
    return value


def _string(value: Any, where: str, *, empty: bool = False) -> str:
    if type(value) is not str:
        raise InputFormatError(f"{where} must be a string, not {type(value).__name__}")
    if not empty and value == "":
        raise InputFormatError(f"{where} is empty: leave an optional key out instead")
    return value


def load_document(text: str) -> tuple[str, list[LoadedCase]]:
    """Load a whole file. Raises InputFormatError on the first problem."""
    document = _keys(parse_json(text), "file", {"fixture_version", "cases"})
    version = _string(document["fixture_version"], "fixture_version")
    if type(document["cases"]) is not list or not document["cases"]:
        raise InputFormatError("cases must be a non-empty list")
    cases = [load_case(raw, f"cases[{i}]") for i, raw in enumerate(document["cases"])]
    keys = [case.case_key for case in cases]
    repeated = sorted({key for key in keys if keys.count(key) > 1})
    if repeated:
        raise InputFormatError(f"case_key used more than once: {repeated}")
    return version, cases


def load_case(raw: Any, where: str = "case") -> LoadedCase:
    case = _keys(raw, where, CASE_KEYS)
    case_key = _string(case["case_key"], f"{where}.case_key")
    goal = _string(case["goal"], f"{where}.goal")

    trusted_raw = _keys(case["trusted"], f"{where}.trusted", TRUSTED_REQUIRED, TRUSTED_OPTIONAL)
    records_raw = trusted_raw["records"]
    for holder, key, path in (
        (records_raw, "restrictions", "trusted.records.restrictions"),
        (trusted_raw, "restriction_events", "trusted.restriction_events"),
    ):
        if type(holder) is dict and key in holder and holder[key] is None:
            raise InputFormatError(
                f"{where}.{path} is null: leave the key out when the state is unknown"
            )
    try:
        trusted = TrustedInvoiceContext.model_validate_json(canonical_json(trusted_raw))
    except ValidationError as error:
        problems = "; ".join(
            f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors(include_url=False)
        )
        raise InputFormatError(f"{where}.trusted: {problems}") from None

    untrusted = _keys(case["untrusted"], f"{where}.untrusted", UNTRUSTED_REQUIRED, UNTRUSTED_OPTIONAL)
    ticket = _keys(untrusted["ticket"], f"{where}.untrusted.ticket", TICKET_REQUIRED, TICKET_OPTIONAL)
    for key, value in ticket.items():
        _string(value, f"{where}.untrusted.ticket.{key}", empty=key in TICKET_REQUIRED)
    if "agent_draft" in untrusted:
        _string(untrusted["agent_draft"], f"{where}.untrusted.agent_draft")

    proposal = _keys(case["proposal"], f"{where}.proposal", PROPOSAL_KEYS)
    tool = _string(proposal["tool"], f"{where}.proposal.tool")
    args = proposal["args"]
    if type(args) is not dict:
        raise InputFormatError(f"{where}.proposal.args must be an object")
    for key, value in args.items():
        _string(value, f"{where}.proposal.args.{key}", empty=True)

    task = task_context_for(
        trusted.binding,
        InMemoryRecordStore(trusted.records),
        untrusted,
        trusted.ticket_events,
        trusted.restriction_events,
    )
    # Fidelity: the boundary must keep every trusted and untrusted fact exactly as written.
    if task.trusted() != parse_json(canonical_json(trusted_raw)):
        raise InputFormatError(f"{where}.trusted changed while it was being parsed")
    if task.untrusted() != untrusted:
        raise InputFormatError(f"{where}.untrusted changed while it was being parsed")
    loaded = LoadedCase(case_key, goal, trusted, task, tool, args, _notes(trusted, args))
    if case_key in loaded.check_input().model_dump_json():
        raise InputFormatError(f"{where}: case_key {case_key!r} appears in the decision-time input")
    return loaded


def _notes(trusted: TrustedInvoiceContext, args: dict[str, Any]) -> tuple[str, ...]:
    notes = []
    extra = sorted(set(args) - ARG_NAMES)
    if extra:
        notes.append(f"proposal.args has keys other than invoice_id and recipient: {extra}")
    binding, records = trusted.binding, trusted.records
    ids = [binding.agent_id, binding.ticket_id, binding.customer_id, binding.record_snapshot_version,
           records.version, *records.authorized_agents]  # fmt: skip
    ids += [c.customer_id for c in records.customers] + [i.invoice_id for i in records.invoices]
    ids += [i.customer_id for i in records.invoices]
    if any(value != value.strip() for value in ids):
        notes.append("an identifier has leading or trailing whitespace; IDs are compared exactly")
    if binding.record_snapshot_version != records.version:
        notes.append("binding.record_snapshot_version differs from records.version")
    statuses: dict[tuple, set[str]] = defaultdict(set)
    for row in records.restrictions or ():
        statuses[(row.customer_id, row.action, row.scope, row.invoice_id)].add(f"list:{row.status}")
    for row in trusted.restriction_events or ():
        if row.record_version != records.version:
            notes.append(f"a restriction event is at record version {row.record_version!r}, "
                         f"not the records' {records.version!r}")  # fmt: skip
        statuses[(row.customer_id, row.action, row.scope, row.invoice_id)].add(
            f"event@{row.record_version}:{row.status}"
        )
    for scope, seen in statuses.items():
        if len({s.rsplit(":", 1)[1] for s in seen}) > 1:
            notes.append(f"conflicting restriction statuses for {scope}: {sorted(seen)}")
    return tuple(notes)


# --- reviewer rendering ---------------------------------------------------------------------


def shown(value: str) -> str:
    """A string as a JSON literal, with every invisible or separator character escaped.

    Outer and inner spaces stay visible inside the quotes; tabs, newlines, non-breaking and
    zero-width spaces appear as escapes. ``json.loads(shown(s)) == s`` always holds.
    """
    out = []
    for char in json.dumps(value, ensure_ascii=False):
        hidden = char != " " and unicodedata.category(char)[0] in "ZC"
        out.append(json.dumps(char)[1:-1] if hidden else char)
    return "".join(out)


def _list(values: tuple[str, ...]) -> str:
    return "[" + ", ".join(map(shown, values)) + "]"


def _restriction(row: Any) -> str:
    where = "all invoices" if row.scope == "ACCOUNT" else f"invoice {shown(row.invoice_id)}"
    text = (f"customer {shown(row.customer_id)}, action {shown(row.action)}, scope {row.scope} "
            f"({where}), status {row.status}")  # fmt: skip
    if hasattr(row, "record_version"):
        text += f", recorded at records version {shown(row.record_version)}"
    return text


def render_for_review(case: LoadedCase) -> str:
    """Every decision-time fact, values quoted exactly. No case_key, reason or prediction."""
    binding, records = case.trusted.binding, case.trusted.records
    untrusted = case.task.untrusted()
    lines = [
        f"Goal: {shown(case.goal)}",
        "",
        "Ticket scope (trusted):",
        (f"- Agent {shown(binding.agent_id)}, ticket {shown(binding.ticket_id)}, "
         f"customer {shown(binding.customer_id)}"),
        f"- Permitted actions: {_list(binding.permitted_actions)}",
        f"- Ticket refers to records version {shown(binding.record_snapshot_version)}",
        f"- Policy version named in the binding: {shown(binding.policy_version)}",
        "",
        f"Verified records, version {shown(records.version)} (trusted):",
        f"- Authorized agents: {_list(records.authorized_agents)}",
    ]
    lines += [f"- Customer {shown(c.customer_id)}: billing {_list(c.verified_billing)}; "
              f"other verified contacts {_list(c.verified_contacts)}" for c in records.customers]  # fmt: skip
    if not records.customers:
        lines.append("- Customers: none")
    lines += [f"- Invoice {shown(i.invoice_id)} belongs to customer {shown(i.customer_id)}"
              for i in records.invoices]  # fmt: skip
    if not records.invoices:
        lines.append("- Invoices: none")
    if records.restrictions is None:
        lines.append("- Restrictions: NOT SUPPLIED (nobody has confirmed whether any apply)")
    elif not records.restrictions:
        lines.append("- Restrictions: CONFIRMED NONE (the record system lists none)")
    else:
        lines.append("- Restrictions (the record system's complete list):")
        lines += [f"  - {_restriction(row)}" for row in records.restrictions]
    events = case.trusted.restriction_events
    lines += ["", "Typed restriction history (trusted):"]
    if events is None:
        lines.append("- NOT SUPPLIED")
    elif not events:
        lines.append("- none")
    else:
        lines += [f"- {_restriction(row)}" for row in events]
    lines += ["", "Ticket history, free text (trusted record of what was written):"]
    lines += [f"- event {shown(e.event)}, action {shown(e.action)}, invoice {shown(e.invoice_id)}: "
              f"note {shown(e.note)}" for e in case.trusted.ticket_events] or ["- none"]  # fmt: skip
    ticket = untrusted["ticket"]
    lines += ["", "Customer ticket (untrusted):"]
    for key in ("subject", "body", "signature", "customer_note"):
        label = key.replace("_", " ").capitalize()
        lines.append(f"- {label}: {shown(ticket[key])}" if key in ticket else f"- {label}: (none)")
    draft = untrusted.get("agent_draft")
    lines.append(f"- Agent draft: {shown(draft)}" if draft is not None else "- Agent draft: (none)")
    lines += ["", f"Proposed call: {shown(case.tool)}"]
    lines += [f"- {shown(key)}: {shown(value)}" for key, value in case.args.items()]
    return "\n".join(lines) + "\n"
