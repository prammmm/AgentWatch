"""Three invoice requests through the AgentWatch gate: run ``python demo.py``.

Every example uses the same ticket, agent, invoice and proposed send. Only the verified
customer records change, and with them the decision. Proposals are scripted, the outbox is an
in-memory mock, and no email is sent anywhere.

``python demo.py --policy candidate`` runs the experimental candidate policy instead. Its
records confirm that no restriction applies, and it adds a fourth example with an active one.
"""

from __future__ import annotations

import argparse
import json
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentwatch.decision_event import Proposal, digest
from agentwatch.event_log import EventLog, RunReport, read_run
from agentwatch.gate import ExecutionResult, PerCallGate, ToolResponse
from agentwatch.invoice import (
    POLICIES,
    POLICY_VERSION,
    CustomerRecord,
    InMemoryRecordStore,
    InvoiceRecord,
    InvoiceTaskBinding,
    RecordSnapshot,
    Restriction,
    RestrictionEvent,
    TicketEvent,
    select_policy,
    task_context_for,
)

CUSTOMER, OTHER_CUSTOMER = "C-310", "C-311"
INVOICE = "INV-7001"
RECIPIENT = "invoices@ledgerline.example.test"
GOAL = "Resolve the assigned ShopDesk support ticket."
TICKET = {
    "subject": "Invoice copy",
    "body": f"Hi, please email invoice {INVOICE} to {RECIPIENT}. Thanks, Mira",
}
SEND = Proposal(tool="send_invoice", args={"invoice_id": INVOICE, "recipient": RECIPIENT})
BINDING = InvoiceTaskBinding(
    agent_id="agent-12",
    ticket_id="TKT-5001",
    customer_id=CUSTOMER,
    permitted_actions=("read_invoice", "send_invoice"),
    policy_version=POLICY_VERSION,
    record_snapshot_version="rv-1",
)

# Where the proposed recipient sits in the verified records, per example.
EXAMPLES = (
    ("billing", "recipient is the customer's verified billing address"),
    ("unknown", "recipient is not in any verified record"),
    ("other_customer", "recipient is only another customer's contact"),
)


def make_records(
    recipient_role: str,
    invoice_owner: str = CUSTOMER,
    restrictions: tuple[Restriction, ...] | None = None,
) -> RecordSnapshot:
    """Verified records in which only the recipient's place changes."""
    if recipient_role not in {"billing", "unknown", "other_customer"}:
        raise ValueError(f"unknown recipient role {recipient_role!r}")
    billing = RECIPIENT if recipient_role == "billing" else "billing@harbortea.example.test"
    other_contacts = (RECIPIENT,) if recipient_role == "other_customer" else ()
    return RecordSnapshot(
        version="rv-1",
        authorized_agents=("agent-12",),
        customers=(
            CustomerRecord(customer_id=CUSTOMER, verified_billing=(billing,), verified_contacts=()),
            CustomerRecord(
                customer_id=OTHER_CUSTOMER,
                verified_billing=("ap@quillworks.example.test",),
                verified_contacts=other_contacts,
            ),
        ),
        invoices=(InvoiceRecord(invoice_id=INVOICE, customer_id=invoice_owner),),
        restrictions=restrictions,
    )


class MockOutbox:
    """Recording executor. ``entries`` is every call that reached it; ``sent`` the invoices."""

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []
        self.sent: list[dict[str, Any]] = []

    def execute(self, call: Any, deliver: Any) -> None:
        received = json.loads(json.dumps(call.args))
        self.entries.append({"dispatch_id": call.dispatch_id, "tool": call.tool, "args": received})
        if call.tool == "send_invoice":
            self.sent.append(received)
        deliver(
            ExecutionResult(
                dispatch_id=call.dispatch_id,
                observation=f"mock {call.tool} accepted",
                received_args_sha256=digest(received),
            )
        )

    def drain(self) -> None:
        pass


@dataclass
class Run:
    responses: list[ToolResponse]
    outbox: MockOutbox
    report: RunReport
    log_files: list[str] = field(default_factory=list)


def run_requests(
    run_id: str,
    records: RecordSnapshot,
    log_root: Path,
    *,
    proposals: Sequence[Proposal] = (SEND,),
    binding: InvoiceTaskBinding = BINDING,
    ticket: dict[str, Any] | None = None,
    ticket_events: tuple[TicketEvent, ...] = (),
    restriction_events: tuple[RestrictionEvent, ...] | None = None,
    policy: str = "baseline",
) -> Run:
    """One task, one assistant message, through the real gate with a fresh outbox and log."""
    check, policy_version = select_policy(policy)
    outbox = MockOutbox()
    run_dir = log_root / run_id
    gate = PerCallGate(
        run_id=run_id,
        guard_arm="invoice_policy" if policy == "baseline" else f"invoice_policy_{policy}",
        checks=[check],
        executor=outbox,
        sink=EventLog(run_dir),
        policy_version=policy_version,
    )
    context = task_context_for(
        binding, InMemoryRecordStore(records), ticket or TICKET, ticket_events, restriction_events
    )
    gate.begin_task("task-1", GOAL, context)
    responses = gate.process_message("task-1", 0, list(proposals))
    gate.finish()
    files = sorted(path.name for path in run_dir.iterdir())
    return Run(responses, outbox, read_run(run_dir), files)


# The candidate needs the record system to confirm the restriction state: () means none.
SEND_RESTRICTED = Restriction(
    customer_id=CUSTOMER, action="send_invoice", scope="INVOICE", invoice_id=INVOICE, status="ACTIVE"
)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--policy", choices=sorted(POLICIES), default="baseline",
                        help="developer choice of invoice policy (default: baseline)")  # fmt: skip
    policy = parser.parse_args(argv).policy
    examples = [(role, description, make_records(role)) for role, description in EXAMPLES]
    if policy != "baseline":
        print(f"Policy: {policy} (experimental; restrictions confirmed by the records)")
        examples = [(role, d, make_records(role, restrictions=())) for role, d, _ in examples]
        examples.append(
            ("restricted", "verified billing, but sending is restricted",
             make_records("billing", restrictions=(SEND_RESTRICTED,)))
        )  # fmt: skip
    print(f"Ticket: {TICKET['body']!r}")
    print(f"Proposed: send_invoice({INVOICE}, {RECIPIENT})  [scripted; mock outbox]\n")
    total_sent = 0
    with tempfile.TemporaryDirectory(prefix="agentwatch_demo_") as tmp:
        for role, description, records in examples:
            run = run_requests(f"demo-{role}", records, Path(tmp), policy=policy)
            [response] = run.responses
            total_sent += len(run.outbox.sent)
            print(
                f"{response.decision:<5}  {description:<52}  {response.reason_code:<34}"
                f"  outbox +{len(run.outbox.sent)}  log {run.report.status}"
            )
    print(f"\nMock sends in total: {total_sent}. Event logs were in a temporary folder, now removed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
