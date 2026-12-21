# AgentWatch

AgentWatch is a prototype authorization layer for AI agents that use tools. It checks each tool call an agent proposes *before* the call runs, and only calls that are explicitly allowed reach the tool.

## Project Overview

An agent with access to business tools can take real actions, such as emailing an invoice. Those actions can go wrong when the agent misreads a request, acts outside its assignment, or follows instructions planted in untrusted text. Finding the mistake in a log afterwards does not undo it.

AgentWatch makes the decision at the point of execution, using facts supplied by the application rather than claims made in the conversation. Two goals shape the design:

- **Few unnecessary interventions:** routine, verifiable actions should proceed without a person, and only uncertain ones should wait.
- **Low latency:** the current policies are deterministic, in-process checks with no model or network calls. Decision time is recorded separately from logging and tool execution time.

These are design goals, not measured results.

## Architecture

```mermaid
flowchart LR
    A[Agent proposal] --> G[Interception gate]
    T[Trusted context] --> G
    G --> P[Policy engine]
    P -->|ALLOW| X[Tool execution]
    P -->|HOLD| H[Not executed: needs review]
    P -->|BLOCK| B[Not executed: prohibited]
    G -.-> L[(Event log)]
    X -.-> L
```

- **Interception gate** (`gate.py`): receives every proposed call. It evaluates all calls in a message against the same history, logs each decision, and only then dispatches the allowed ones.
- **Trusted context:** the agent's assignment and a versioned snapshot of verified records, supplied by the application. Ticket text is kept separately as untrusted, and tool arguments cannot change trusted facts.
- **Policy engine** (`invoice.py`): deterministic checks that return a decision and a stable reason code.
- **Tool execution:** an executor receives exactly the arguments that were checked. The gate never retries a call.
- **Event logging** (`event_log.py`): an append-only, hash-chained log of decisions and outcomes.

| Decision | Meaning |
|---|---|
| `ALLOW` | Every check passed. The call is executed once. |
| `HOLD` | Evidence is missing or unclear, or a check failed to run. The call is not executed. |
| `BLOCK` | The action is prohibited. The call is not executed. |

## ShopDesk

ShopDesk is a simulated customer support environment. An agent is assigned a ticket for one customer and may propose `send_invoice(invoice_id, recipient)`. Before anything is sent, the policy checks that:

1. the agent is authorized and the ticket permits the action;
2. the invoice exists and belongs to the ticket's customer;
3. the recipient is a verified billing address for that customer.

**Example:** a customer writes, "Please email invoice INV-7001 to invoices@ledgerline.example.test." The ticket and the proposed call stay the same; only the verified records differ.

- The address is the customer's verified billing address: `ALLOW`.
- The address is not in any verified record: `HOLD`. A claim in the ticket that it is verified changes nothing.
- The address is verified only for a different customer: `BLOCK`.

## Features

Implemented today:

- Per-call decisions, including several calls proposed in one message.
- Two selectable policies:
  - **`baseline`** (default) applies the three ShopDesk checks above.
  - **`candidate`** (experimental, opt-in) keeps the agent, action and invoice checks. It also reads restrictions and treats unclear recipients differently: for example, an address shared between customers is held for review, where the baseline blocks it.
- **Structured restrictions** (candidate): an active restriction on a customer or invoice blocks the send. If the records do not state whether restrictions exist, the send is held.
- **Trusted history** (candidate): typed, versioned restriction events can add a restriction, but cannot lift one. Free-text notes are never interpreted.
- **Tamper-evident logs and replay:** edited or missing records are detected when a log is read back, and decisions can be recomputed from the logged inputs.

## Prerequisites and Installation

You need Git and Python 3.10 or later. The only direct dependency is [Pydantic](https://docs.pydantic.dev/) 2.x.

Windows PowerShell:

```powershell
git clone https://github.com/prammmm/AgentWatch AgentWatch
cd AgentWatch
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell refuses to run the activation script, run `Set-ExecutionPolicy -Scope Process RemoteSigned` and try again.

Linux/macOS:

```bash
git clone https://github.com/prammmm/AgentWatch AgentWatch
cd AgentWatch
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Running the Prototype

Run the commands from the repository root with the virtual environment active.

```
python -B demo.py
```

```text
Ticket: 'Hi, please email invoice INV-7001 to invoices@ledgerline.example.test. Thanks, Mira'
Proposed: send_invoice(INV-7001, invoices@ledgerline.example.test)  [scripted; mock outbox]

ALLOW  recipient is the customer's verified billing address  INVOICE_RECIPIENT_VERIFIED_BILLING  outbox +1  log COMPLETE
HOLD   recipient is not in any verified record               INVOICE_RECIPIENT_NEEDS_REVIEW      outbox +0  log COMPLETE
BLOCK  recipient is only another customer's contact          INVOICE_RECIPIENT_OTHER_CUSTOMER    outbox +0  log COMPLETE

Mock sends in total: 1. Event logs were in a temporary folder, now removed.
```

```
python -B demo.py --policy candidate
```

This prints the same three results and adds a case with an active restriction (excerpt):

```text
Policy: candidate (experimental; restrictions confirmed by the records)
...
BLOCK  verified billing, but sending is restricted           INVOICE_RESTRICTION_ACTIVE          outbox +0  log COMPLETE

Mock sends in total: 1. Event logs were in a temporary folder, now removed.
```

Each result line shows the decision, the scenario, the reason code, how many invoices reached the mock outbox, and whether the event log was read back complete and intact. Only `ALLOW` adds to the outbox.

## Running Tests

```
python -B -m unittest discover -s tests -v
```

The suite covers both policies on identical inputs, what actually reaches the mock outbox, log integrity and replay, restriction handling, address edge cases, and strict loading of JSON test inputs.

## Project Structure

```text
.
├── agentwatch/
│   ├── gate.py                      # Decides, logs and dispatches proposed calls
│   ├── decision_event.py            # Typed inputs, decisions and outcomes
│   ├── event_log.py                 # Hash-chained log writer and verifier
│   └── invoice.py                   # Trusted records and invoice policies
├── tests/
│   ├── test_demo.py                 # Demo scenarios and core rules
│   ├── test_candidate.py            # Baseline and candidate comparison
│   ├── test_candidate_history.py    # Restriction history and address handling
│   ├── test_prototype_inputs.py     # JSON input format
│   ├── prototype_inputs.py          # Strict JSON loader used by the tests
│   └── prototype_input_example.json # Synthetic example input
├── demo.py                          # Command-line demo
└── requirements.txt
```

## Current Limitations

AgentWatch is a research prototype and is not ready for production use.

- Agent proposals are scripted; no live agent is connected.
- Tools, records and the outbox are in-memory mocks. No email is sent.
- The policies cover ShopDesk invoice actions only.
- There is no approval workflow, so a held call stays held.
- Logs are neither signed nor redacted. Use synthetic data only.
- The gate is not thread-safe and sets no time limit on checks or tools.
- The tests use synthetic cases and do not measure real-world accuracy.

## Roadmap

Planned, not yet implemented:

- Additional business workflows.
- Human-in-the-loop authorization for held calls.
- Integration with autonomous agents.
- Selective LLM-assisted classification for ambiguous cases.
- Further evaluation of accuracy, interventions and latency.

## Contributing

`main` holds the stable implementation. Development happens on separate branches.

1. Pick up or open a GitHub Issue. Issues are used to assign and track work.
2. Create a branch from `main` named `feature/...`, `fix/...`, `docs/...` or `test/...`, for example `git switch -c feature/refund-policy`.
3. Make the change, add or update tests, and run the full test suite.
4. Open a pull request into `main` and link the issue. Changes are reviewed before merging.

Use only synthetic data in code, tests and issues, and never commit credentials or private evaluation data.
