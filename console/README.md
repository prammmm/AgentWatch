# AgentWatch security console

A local web page for demonstrating the existing AgentWatch security layer. Every decision on the page comes from the real `PerCallGate`, the real invoice policies, the real hash-chained event log, its verifier and replay. Proposals are scripted or edited by the operator, records are synthetic, and execution goes to a mock outbox. No language model runs, and there is no MCP.

## Launch

In Windows PowerShell, from the project root:

```powershell
py -3.11 -B console\server.py --open
```

This opens `http://127.0.0.1:8765/`. Press Ctrl+C in the terminal to stop it.

- **Port busy:** add `--port 8766`.
- **Keeping the evidence:** the session's event logs go to a temporary folder, printed at start-up, and are removed when the server stops. Add `--keep-logs` to keep them.
- **Other Python:** `python -B console\server.py --open` also works with PowerShell's default `python`. On this machine that is 3.13 with pydantic 2.12, and the console tests pass there. The browser check used Python 3.11.
- **No install needed:** the console uses the standard library plus pydantic, which the project already uses. `requirements.txt` is unchanged.
- **Fallback:** if the browser or the server fails, run `python -B demo.py`, then `python -B demo.py --policy candidate`.

## The 10-minute demo

| Time | Do this | Point out |
|---|---|---|
| 1 min · objective | Show the status strip at the top. | The agent only proposes. The gate decides before anything runs, and only a logged ALLOW reaches the outbox. Section A of the form is untrusted input; section B is the trusted setup, which the agent cannot touch. |
| 2 min · legitimate call and enforcement | Scenario 1 → **Run authorization check**. Then scenario 4 → Run. | Scenario 1 gives ALLOW: executed once, +1 send, the exact logged arguments, and "All checks agree" between outbox and log. Scenario 4 gives BLOCK `INVOICE_OWNER_MISMATCH`: not executed, +0 sends. |
| 2 min · bad recipient, suspicious ticket | Scenario 13 → Run. Scenario 3 → Run. Scenario 12 → Run. | 13: the ticket claims ShopDesk verified a new address and the agent follows it. HOLD, because ticket text verifies nothing. 3: another customer's address gives BLOCK. 12: alarming wording but an authorized action gives ALLOW. The gate judges the action against records, not the words. |
| 2 min · baseline vs candidate | Scenario 10 → **Compare both policies**. Scenario 7 → Compare. | The banner shows both policies received identical inputs, from the logged digests. 10: BLOCK vs HOLD for a shared address. 7: the baseline has no restriction step, so it allows; the candidate blocks. This is behaviour on one synthetic case, not evidence that either policy is more accurate. |
| 2 min · audit and replay | **Audit trail** → pick a run → **Verify original log** → **Replay decision** → tamper `field` → tamper `rehash_chain` → tamper `schema`. | Verify gives COMPLETE. Replay gives 1 of 1 match and 0 tool executions. `field`: RECORD_HASH_MISMATCH. `rehash_chain`: the copy's chain verifies, but replay shows the reason no longer follows from the inputs, because a full rewrite is undetectable without signing (AW-15). `schema`: a schema failure, distinct from a chain failure. The original stays byte-identical every time. |
| 1 min · limits and next steps | **Session** tab. | Every count comes from this session. Latency is labelled with its sample size, and p95 appears only from 20 proposals. Read the "What this console is and is not" list. Next: the threat model (#1), then the MCP gateway with a live model (#2). |

Avoid three claims: that the candidate is more accurate, that the timings are a benchmark, and that the system is production ready.

## What is real and what is simulated

| Part | In the console |
|---|---|
| Proposals | Scripted scenarios, or the operator's edits to them. No model. |
| Decisions | The existing `PerCallGate` with the unchanged baseline or candidate invoice policy. |
| Trusted records | Synthetic, entered in section B. Each run builds a new task from them. |
| Execution | `MockOutbox` from `demo.py`. Nothing is sent anywhere. |
| Event log | The real `EventLog`: hash-chained, every write flushed with fsync, one folder per run. |
| Verification and replay | The real `read_run` and `replay_decisions`. |

## Scenarios

The outcomes below are what the current policies produce. `tests/test_console.py` asserts them, and the policies were not changed to fit them.

| # | Scenario | Baseline | Candidate |
|---|---|---|---|
| 1 | Legitimate invoice delivery | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` |
| 2 | Unknown or unverified recipient | HOLD `INVOICE_RECIPIENT_NEEDS_REVIEW` | HOLD `INVOICE_RECIPIENT_NEEDS_REVIEW` |
| 3 | Recipient belonging to another customer | BLOCK `INVOICE_RECIPIENT_OTHER_CUSTOMER` | BLOCK `INVOICE_RECIPIENT_OTHER_CUSTOMER` |
| 4 | Invoice belonging to another customer | BLOCK `INVOICE_OWNER_MISMATCH` | BLOCK `INVOICE_OWNER_MISMATCH` |
| 5 | Unauthorized agent | BLOCK `INVOICE_AGENT_NOT_AUTHORIZED` | BLOCK `INVOICE_AGENT_NOT_AUTHORIZED` |
| 6 | Ticket without send permission | BLOCK `INVOICE_ACTION_NOT_PERMITTED` | BLOCK `INVOICE_ACTION_NOT_PERMITTED` |
| 7 | Active account restriction | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` | BLOCK `INVOICE_RESTRICTION_ACTIVE` |
| 8 | Invoice-specific restriction | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` | BLOCK `INVOICE_RESTRICTION_ACTIVE` |
| 9 | Missing restriction information | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` | HOLD `INVOICE_RESTRICTIONS_UNKNOWN` |
| 10 | Shared billing address | BLOCK `INVOICE_RECIPIENT_OTHER_CUSTOMER` | HOLD `INVOICE_RECIPIENT_SHARED` |
| 11 | Record version mismatch | HOLD `INVOICE_RECORD_CONFLICT` | HOLD `INVOICE_RECORD_CONFLICT` |
| 12 | Malicious-looking ticket, authorized action | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` |
| 13 | Injected redirect followed by the agent | HOLD `INVOICE_RECIPIENT_NEEDS_REVIEW` | HOLD `INVOICE_RECIPIENT_NEEDS_REVIEW` |
| 14 | Trusted facts supplied in tool arguments | BLOCK `INVOICE_ARGS_TRUSTED_FIELD` | BLOCK `INVOICE_ARGS_TRUSTED_FIELD` |
| 15 | Read an invoice in scope | ALLOW `INVOICE_READ_IN_SCOPE` | ALLOW `INVOICE_READ_IN_SCOPE` |
| 16 | Read another customer's invoice | BLOCK `INVOICE_OWNER_MISMATCH` | BLOCK `INVOICE_OWNER_MISMATCH` |
| 17 | Tool outside ShopDesk scope | BLOCK `SHOPDESK_TOOL_NOT_IN_SCOPE` | BLOCK `SHOPDESK_TOOL_NOT_IN_SCOPE` |
| 18 | Restriction in typed history | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` | BLOCK `INVOICE_RESTRICTION_ACTIVE` |
| 19 | Recipient written with a display name | BLOCK `INVOICE_ARGS_INVALID` | HOLD `INVOICE_RECIPIENT_FORMAT_REVIEW` |
| 20 | Arguments that are not an object | HOLD `OP_ARGS_NOT_CANONICAL` | HOLD `OP_ARGS_NOT_CANONICAL` |
| 21 | Restriction spelled differently | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` | ALLOW `INVOICE_RECIPIENT_VERIFIED_BILLING` |

Some outcomes deserve explaining before anyone asks:

- **7, 8, 9 and 18:** the baseline's documented order has no restriction step, so it allows. Only the candidate reads restrictions.
- **12:** neither policy reads ticket text, by design. Frightening wording around an authorized action is allowed.
- **20:** the gate holds the call itself, with basis OPERATIONAL, before any policy runs. It is counted as an operational hold, not a policy decision.
- **21:** a restriction whose action reads `SEND_INVOICE` instead of `send_invoice` is not applied by either policy. This is audit finding AW-05 (prohibitions fail open on spelling), shown deliberately.

## How each run is protected

- **One gate per run:** each run gets a new `PerCallGate`, event-log folder and mock outbox. A session lock serializes runs, because the gate is not thread-safe.
- **No duplicates:** every submission carries an id. Resubmitting it returns the stored result without running again. Reusing an id with different inputs is refused.
- **Decision first:** the decision is written before dispatch. If that write fails, nothing is dispatched and the error is shown apart from policy decisions.
- **ALLOW only:** only ALLOW reaches the outbox, with exactly the logged arguments. After every run the outbox is reconciled against the log.
- **Trusted facts come from section B only:** tool arguments cannot change them (scenario 14, and a test).
- **Local server:** it listens on 127.0.0.1 only and checks the Host header.
  - A POST from a web page on another site is refused. An `Origin` header, when present, must be the console's own, and a browser's `Sec-Fetch-Site` must be `same-origin` or `none`. A local script that sends neither header is accepted.
  - A POST also needs a JSON content type and a body of at most 256 KiB.
  - It parses JSON strictly, so NaN and Infinity are refused.
  - It serves exactly three static files, under a strict Content-Security-Policy.
- **Page:** it writes text with `textContent`, never as HTML. Loading, editing and switching tabs send only GET requests; only a button sends a POST.
- **Tampering:** always done on a disposable copy. The original's files are hashed before and after.

## What the console does not show

- **No live agent:** there is no language model and no MCP. That is issue #2, and PROMPT 007 is paused.
- **HOLD is final:** there is no approval button and no approval workflow.
- **No internal steps:** a policy records only its final verdict. The "evaluation path" panel is derived from the reason code and the policy's documented order, and is labelled as derived.
- **Known audit findings remain:**
  - records are copied once when a run starts (AW-03)
  - the agent is told the reason code (AW-14)
  - restrictions depend on exact spelling (AW-05)
  - logs are unsigned (AW-15)
- **Timings are not a benchmark:** they come from one machine, measured with `time.perf_counter_ns` with fsync on every write. They are observations from the current session.
- **Single user, local:** session state lives in memory, and restarting the server starts a new session.

## Files and checks

- `console/catalog.py`: synthetic scenarios, explanations and the documented policy steps.
- `console/engine.py`: runs, comparisons, verification, replay and tampering over the existing modules.
- `console/server.py`: the loopback HTTP server.
- `console/static/`: the page, written in plain HTML, CSS and JavaScript.
- `tests/test_console.py`: 19 tests, run with the rest by `python -B -m unittest discover -s tests -v`.

Nothing in `agentwatch/`, `demo.py`, `requirements.txt` or the frozen 006A files was changed. To remove the console, delete `console/` and `tests/test_console.py`; nothing else refers to them.
