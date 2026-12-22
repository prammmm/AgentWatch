"""Session engine for the console: every submission runs through the real AgentWatch gate.

One submission becomes one fresh run: its own ``PerCallGate``, event-log directory and mock
outbox, one task and one assistant message holding one proposal. Runs share nothing except this
session's bookkeeping, which one lock protects. The gate is not thread-safe, so no gate outlives
the request that built it.

Nothing here decides a call. Decisions, reason codes, execution status, log verification and
replay come from ``agentwatch``. The engine validates operator input, builds the trusted context
with ``task_context_for``, times the gate's stages, checks the mock outbox against the log, and
reports what happened.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
import shutil
import statistics
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from agentwatch.decision_event import LOG_RECORD, Proposal, TaskContext, canonical_json, digest
from agentwatch.event_log import EVENTS, MANIFEST, EventLog, RunReport, read_run
from agentwatch.gate import GateRunAborted, PerCallGate, replay_decisions, resolve, run_checks
from agentwatch.invoice import (
    POLICIES,
    POLICY_VERSION,
    TOOLS,
    InMemoryRecordStore,
    InvoiceTaskBinding,
    RecordSnapshot,
    RestrictionEvent,
    select_policy,
    task_context_for,
)
from demo import GOAL, MockOutbox

from . import catalog

TASK_ID = "task-1"
LIMITS = {"text": 320, "tool": 64, "subject": 200, "body": 4000, "args_json": 4000, "list": 40}
POLICY_NAMES = tuple(POLICIES)  # ("baseline", "candidate")
CHECK_CLASSES = {cls.name: cls for cls, _ in POLICIES.values()}
_SUBMISSION_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
_RUN_ID = re.compile(r"^(?:run|cmp)-\d{4,6}-(?:baseline|candidate)$")
_LATENCY = ("decision_ns", "logging_ns", "executor_ns", "process_message_ns")


class InputError(ValueError):
    """The request was refused before any gate was built. Nothing ran."""


class ConflictError(InputError):
    """A submission id was reused with different input. Nothing ran."""


class NotFound(LookupError):
    """No such run in this session."""


def utc() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- operator input ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Submission:
    submission_id: str
    kind: str  # "run" or "compare"
    policy: str | None
    scenario_id: str | None
    matches_preset: bool | None
    payload_sha256: str
    untrusted: dict[str, str]
    tool: str
    args: Any
    binding: InvoiceTaskBinding
    records: RecordSnapshot
    restriction_events: tuple[RestrictionEvent, ...] | None


def _fields(value: Any, where: str, names: set[str]) -> dict[str, Any]:
    if type(value) is not dict:
        raise InputError(f"{where} must be an object")
    missing, extra = names - set(value), set(value) - names
    if missing:
        raise InputError(f"{where} is missing: {', '.join(sorted(missing))}")
    if extra:
        raise InputError(f"{where} has unexpected fields: {', '.join(sorted(extra))}")
    return value


def _text(value: Any, where: str, limit: int = LIMITS["text"], *, multiline: bool = False) -> str:
    if type(value) is not str:
        raise InputError(f"{where} must be text")
    if len(value) > limit:
        raise InputError(f"{where} is longer than {limit} characters")
    if any(not (char.isprintable() or (multiline and char in "\n\t")) for char in value):
        raise InputError(f"{where} contains control or invisible characters")
    return value


def _scan(value: Any, where: str) -> None:
    """Every string in the trusted setup is short and printable; every list is short."""
    if type(value) is str:
        _text(value, where)
    elif type(value) is list:
        if len(value) > LIMITS["list"]:
            raise InputError(f"{where} has more than {LIMITS['list']} entries")
        for index, item in enumerate(value):
            _scan(item, f"{where}[{index}]")
    elif type(value) is dict:
        for key, item in value.items():
            _scan(item, f"{where}.{key}")


def _model(model: Any, data: Any, where: str) -> Any:
    """Strict pydantic validation of trusted data, with the first problem as a readable message."""
    try:
        return model.model_validate_json(json.dumps(data))
    except ValidationError as error:
        first = error.errors()[0]
        location = ".".join(str(part) for part in first["loc"])
        raise InputError(f"{where}{'.' + location if location else ''}: {first['msg']}") from None


def parse_submission(payload: Any, kind: str) -> Submission:
    """Validate a run or compare request. Raises InputError; never runs anything."""
    names = {"submission_id", "scenario_id", "untrusted", "proposal", "trusted"} | (
        {"policy"} if kind == "run" else set()
    )
    payload = _fields(payload, "request", names)
    submission_id = payload["submission_id"]
    if type(submission_id) is not str or not _SUBMISSION_ID.match(submission_id):
        raise InputError("submission_id must be 8 to 64 letters, digits or hyphens")
    policy = payload.get("policy")
    if kind == "run" and policy not in POLICY_NAMES:
        raise InputError(f"policy must be one of {', '.join(POLICY_NAMES)}")
    scenario_id = payload["scenario_id"]
    if scenario_id is not None and scenario_id not in catalog.BY_ID:
        raise InputError("scenario_id is not a known scenario")

    untrusted = _fields(payload["untrusted"], "untrusted", {"subject", "body"})
    _text(untrusted["subject"], "untrusted.subject", LIMITS["subject"])
    _text(untrusted["body"], "untrusted.body", LIMITS["body"], multiline=True)

    proposal = _fields(payload["proposal"], "proposal", {"tool", "args"})
    tool = _text(proposal["tool"], "proposal.tool", LIMITS["tool"])
    try:
        args_size = len(json.dumps(proposal["args"]))
    except (TypeError, ValueError, RecursionError):
        raise InputError("proposal.args must be JSON") from None
    if args_size > LIMITS["args_json"]:
        raise InputError(f"proposal.args is longer than {LIMITS['args_json']} characters as JSON")

    trusted = _fields(payload["trusted"], "trusted", {
        "agent_id", "ticket_id", "customer_id", "permitted_actions", "record_snapshot_version", "records",
        "restriction_events",
    })  # fmt: skip
    _scan(trusted, "trusted")
    binding = _model(InvoiceTaskBinding, {
        "agent_id": trusted["agent_id"], "ticket_id": trusted["ticket_id"], "customer_id": trusted["customer_id"],
        "permitted_actions": trusted["permitted_actions"], "policy_version": POLICY_VERSION,
        "record_snapshot_version": trusted["record_snapshot_version"],
    }, "trusted")  # fmt: skip
    records = _model(RecordSnapshot, trusted["records"], "trusted.records")
    events = trusted["restriction_events"]
    if events is not None:
        if type(events) is not list:
            raise InputError("trusted.restriction_events must be a list or null")
        events = tuple(_model(RestrictionEvent, e, f"trusted.restriction_events[{i}]") for i, e in enumerate(events))

    inputs = {key: payload[key] for key in ("untrusted", "proposal", "trusted")}
    matches = None if scenario_id is None else canonical_json(inputs) == canonical_json(catalog.payload(scenario_id))
    return Submission(
        submission_id=submission_id,
        kind=kind,
        policy=policy,
        scenario_id=scenario_id,
        matches_preset=matches,
        payload_sha256=digest({key: value for key, value in payload.items() if key != "submission_id"}),
        untrusted={"subject": untrusted["subject"], "body": untrusted["body"]},
        tool=tool,
        args=proposal["args"],
        binding=binding,
        records=records,
        restriction_events=events,
    )


# --- reading a run directory for display ------------------------------------------------------


def _file_hashes(run_dir: Path) -> dict[str, str]:
    if not run_dir.is_dir():
        return {}
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(run_dir.iterdir()) if p.is_file()}


def _summary(record: dict[str, Any]) -> str:
    kind = record.get("record_type")
    if kind == "RUN_STARTED":
        return f"run {record.get('run_id')} · {record.get('guard_arm')} · {record.get('policy_version')}"
    if kind == "CONTEXT":
        return f"task {record.get('task_id')} · message {record.get('message_index')} · history frozen"
    if kind == "DECISION":
        return f"{record.get('tool')} → {record.get('decision')} · {record.get('reason_code')}"
    if kind == "OUTCOME":
        return f"outcome {record.get('status')}"
    if kind == "RUN_ABORTED":
        return f"run aborted · {record.get('reason_code')}"
    return "unrecognised record"


def _records(run_dir: Path) -> list[dict[str, Any]]:
    """The event file as stored, line by line. Display only; ``read_run`` does the verifying."""
    try:
        data = (run_dir / EVENTS).read_bytes()
    except OSError:
        return []
    rows = []
    for line_number, line in enumerate(data.split(b"\n")):
        if not line:
            continue
        try:
            envelope = json.loads(line)
            record = envelope["record"]
            if type(record) is not dict:
                raise TypeError
        except (ValueError, KeyError, TypeError, AttributeError):
            rows.append({"line": line_number, "unreadable": True})
            continue
        rows.append({
            "line": line_number, "seq": envelope.get("seq"), "prev_hash": envelope.get("prev_hash"),
            "record_hash": envelope.get("record_hash"), "record_type": record.get("record_type"),
            "summary": _summary(record), "record": record,
        })  # fmt: skip
    return rows


def _verification(report: RunReport) -> dict[str, Any]:
    issues = [{"code": i.code, "seq": i.seq, "detail": i.detail, "category": catalog.issue_category(i.code)}
              for i in report.issues]  # fmt: skip
    return {
        "status": report.status,
        "issues": issues,
        "gaps": [{"code": g.code, "seq": g.seq, "detail": g.detail} for g in report.gaps],
        "by_category": {c: sorted({i["code"] for i in issues if i["category"] == c})
                        for c in ("hash_chain", "schema", "consistency")},  # fmt: skip
        "counts": report.counts(),
    }


def _envelope_hash(envelope: dict[str, Any]) -> str:
    return digest({key: envelope[key] for key in ("seq", "prev_hash", "record")})


def _tamper_copy(run_dir: Path, mode: str) -> dict[str, Any]:
    """Edit the first DECISION record of a disposable copy. Never called on an original run."""
    path = run_dir / EVENTS
    lines = path.read_bytes().split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    envelopes = [json.loads(line) for line in lines]
    index = next((i for i, e in enumerate(envelopes) if e["record"].get("record_type") == "DECISION"), None)
    if index is None:
        raise InputError("this run has no decision record to edit")
    envelope = envelopes[index]
    record = envelope["record"]
    if mode == "schema":
        field, new = "decision", "APPROVED"
    elif record.get("basis") == "OPERATIONAL":  # an OP_ code keeps the basis consistent
        field = "reason_code"
        new = "OP_CHECK_ERROR" if record[field] != "OP_CHECK_ERROR" else "OP_ARGS_NOT_CANONICAL"
    else:
        field = "reason_code"
        review = "INVOICE_RECIPIENT_NEEDS_REVIEW"
        new = review if record[field] != review else "INVOICE_RECIPIENT_VERIFIED_BILLING"
    old, record[field] = record[field], new
    try:
        LOG_RECORD.validate_json(json.dumps(record))
        schema_valid, schema_error = True, None
    except ValidationError as error:
        schema_valid, schema_error = False, error.errors()[0]["msg"]
    rehashed = "none"
    if mode in ("rehash_record", "rehash_chain"):
        envelope["record_hash"] = _envelope_hash(envelope)
        rehashed = "record"
    if mode == "rehash_chain":
        head = envelope["record_hash"]
        for later in envelopes[index + 1 :]:
            later["prev_hash"] = head
            later["record_hash"] = _envelope_hash(later)
            head = later["record_hash"]
        manifest_path = run_dir / MANIFEST
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_bytes())
            manifest["chain_head"] = head
            manifest_path.write_bytes(canonical_json(manifest).encode("ascii") + b"\n")
        rehashed = "chain_and_manifest"
    path.write_bytes(b"".join(canonical_json(e).encode("ascii") + b"\n" for e in envelopes))
    return {"seq": envelope["seq"], "record_type": "DECISION", "field": field, "old": old, "new": new,
            "schema_valid": schema_valid, "schema_error": schema_error, "rehashed": rehashed}  # fmt: skip


def latency(values: list[int | None]) -> dict[str, Any]:
    """Median always; nearest-rank p95 only from 20 samples. Each value is one proposal's total."""
    samples = sorted(v for v in values if v is not None)
    n = len(samples)
    if not n:
        return {"n": 0, "median_ms": None, "p95_ms": None, "min_ms": None, "max_ms": None}
    return {
        "n": n,
        "median_ms": statistics.median(samples) / 1e6,
        "p95_ms": samples[math.ceil(0.95 * n) - 1] / 1e6 if n >= 20 else None,
        "min_ms": samples[0] / 1e6,
        "max_ms": samples[-1] / 1e6,
    }


# --- the session ------------------------------------------------------------------------------


class Session:
    """One console session. Thread-safe through one lock; every run gets its own gate."""

    def __init__(self, root: Path | None = None, *, keep: bool = False,
                 sink_factory: Callable[[Path], Any] = EventLog):  # fmt: skip
        self._owns_root = root is None
        self.root = Path(tempfile.mkdtemp(prefix="agentwatch_console_")) if root is None else Path(root)
        self.keep = keep
        self.started_utc = utc()
        self._sink_factory = sink_factory
        self._lock = threading.Lock()
        self._runs: dict[str, dict[str, Any]] = {}
        self._submissions: dict[str, tuple[str, str, dict[str, Any]]] = {}
        self._counters = Counter()

    def close(self) -> None:
        if self._owns_root and not self.keep:
            shutil.rmtree(self.root, ignore_errors=True)

    # Requests.

    def meta(self) -> dict[str, Any]:
        return {
            "status": catalog.STATUS,
            "policies": [{"name": name, "check": cls.name, "version": version}
                         for name, (cls, version) in POLICIES.items()],  # fmt: skip
            "default_policy": "baseline",
            "tools": sorted(TOOLS),
            "binding_policy_version": POLICY_VERSION,
            "goal": GOAL,
            "scenarios": [{key: s[key] for key in ("number", "id", "group", "title", "summary", "payload")}
                          for s in catalog.SCENARIOS],  # fmt: skip
            "tamper_modes": [{"id": mode, "description": text} for mode, text in catalog.TAMPER_MODES.items()],
            "limits": LIMITS,
            "session_started_utc": self.started_utc,
        }

    def run(self, payload: Any) -> dict[str, Any]:
        with self._lock:
            sub = parse_submission(payload, "run")
            cached = self._cached(sub)
            if cached is not None:
                return cached
            self._counters["single"] += 1
            run_id = f"run-{self._counters['single']:04d}-{sub.policy}"
            proposal, context = self._inputs(sub)
            result = self._execute(sub, sub.policy, run_id, "single", None, proposal, context)
            self._submissions[sub.submission_id] = (sub.payload_sha256, sub.kind, result)
            return result

    def compare(self, payload: Any) -> dict[str, Any]:
        """Both policies on the same Proposal and TaskContext objects, each with its own gate and outbox."""
        with self._lock:
            sub = parse_submission(payload, "compare")
            cached = self._cached(sub)
            if cached is not None:
                return cached
            self._counters["comparisons"] += 1
            cid = f"cmp-{self._counters['comparisons']:04d}"
            proposal, context = self._inputs(sub)
            runs = [self._execute(sub, policy, f"{cid}-{policy}", "comparison", cid, proposal, context)
                    for policy in POLICY_NAMES]  # fmt: skip
            result = {
                "comparison_id": cid,
                "runs": runs,
                "identical_inputs": self._identical(runs),
                "differences": self._differences(runs),
            }
            self._submissions[sub.submission_id] = (sub.payload_sha256, sub.kind, result)
            return result

    def list_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = []
            for entry in reversed(self._runs.values()):
                r = entry["result"]
                rows.append({
                    "run_id": r["run_id"], "kind": r["kind"], "comparison_id": r["comparison_id"],
                    "submitted_at_utc": r["submitted_at_utc"], "scenario": r["scenario"], "policy": r["policy"]["name"],
                    "tool": r["proposal"]["tool"], "decision": r["decision"], "execution": r["execution"]["status"],
                    "log_status": r["log"]["status"], "reconciled": r["reconciliation"]["ok"],
                    "operational_error": r["operational_error"] is not None,
                })  # fmt: skip
            return rows

    def run_detail(self, run_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self._entry(run_id)
            return {"result": entry["result"], "records": _records(entry["dir"]), "files": _file_hashes(entry["dir"])}

    def verify(self, run_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self._entry(run_id)
            self._counters["verifications"] += 1
            return {"run_id": run_id, "checked_at_utc": utc(), **_verification(read_run(entry["dir"])),
                    "files": _file_hashes(entry["dir"])}  # fmt: skip

    def replay(self, run_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self._entry(run_id)
            before = self._executions()
            result = self._replay(read_run(entry["dir"]))
            result["tool_executions_during_replay"] = self._executions() - before
            self._counters["replays"] += 1
            self._counters["replayed_decisions"] += result["replayed"]
            self._counters["replay_tool_executions"] += result["tool_executions_during_replay"]
            return {"run_id": run_id, **result}

    def tamper(self, run_id: str, payload: Any) -> dict[str, Any]:
        mode = _fields(payload, "request", {"mode"})["mode"]
        if mode not in catalog.TAMPER_MODES:
            raise InputError(f"mode must be one of {', '.join(catalog.TAMPER_MODES)}")
        with self._lock:
            entry = self._entry(run_id)
            source = entry["dir"]
            before = _file_hashes(source)
            self._counters["tamper_copies"] += 1
            copy_id = f"{run_id}-{mode}-{self._counters['tamper_copies']:03d}"
            target = self.root / "tamper" / copy_id
            shutil.copytree(source, target)
            edit = _tamper_copy(target, mode)
            copy_report = read_run(target)
            original = _verification(read_run(source))
            unchanged = _file_hashes(source) == before
            self._counters["tamper_originals_unchanged"] += unchanged
            return {
                "run_id": run_id,
                "copy_id": copy_id,
                "mode": mode,
                "description": catalog.TAMPER_MODES[mode],
                "edit": edit,
                "copy": {**_verification(copy_report), "records": _records(target)},
                "copy_replay": self._replay(copy_report),
                "original": original,
                "original_files": before,
                "original_unchanged": unchanged,
            }

    def summary(self) -> dict[str, Any]:
        with self._lock:
            entries = list(self._runs.values())
            return {
                "session_started_utc": self.started_utc,
                "single": self._block([e for e in entries if e["result"]["kind"] == "single"]),
                "comparison": {**self._block([e for e in entries if e["result"]["kind"] == "comparison"]),
                               "comparisons": self._counters["comparisons"]},  # fmt: skip
                "audit": {key: self._counters[key] for key in (
                    "verifications", "replays", "replayed_decisions", "replay_tool_executions", "tamper_copies",
                    "tamper_originals_unchanged", "duplicate_submissions")},  # fmt: skip
            }

    # Internals.

    def _cached(self, sub: Submission) -> dict[str, Any] | None:
        known = self._submissions.get(sub.submission_id)
        if known is None:
            return None
        if known[:2] != (sub.payload_sha256, sub.kind):
            raise ConflictError("this submission id was already used with different input; nothing was run")
        self._counters["duplicate_submissions"] += 1
        return known[2] | {"duplicate_submission": True}

    def _entry(self, run_id: str) -> dict[str, Any]:
        if not _RUN_ID.match(run_id) or run_id not in self._runs:
            raise NotFound(run_id)
        return self._runs[run_id]

    def _executions(self) -> int:
        return sum(e["result"]["outbox"]["executions"] for e in self._runs.values())

    @staticmethod
    def _inputs(sub: Submission) -> tuple[Proposal, TaskContext]:
        """The proposal and the trusted context are built separately; no argument reaches the context."""
        context = task_context_for(sub.binding, InMemoryRecordStore(sub.records), sub.untrusted, (),
                                   sub.restriction_events)  # fmt: skip
        return Proposal(tool=sub.tool, args=sub.args), context

    def _execute(self, sub: Submission, policy: str, run_id: str, kind: str, comparison_id: str | None,
                 proposal: Proposal, context: TaskContext) -> dict[str, Any]:  # fmt: skip
        check, version = select_policy(policy)
        guard_arm = "invoice_policy" if policy == "baseline" else f"invoice_policy_{policy}"  # as in demo.py
        run_dir = self.root / "runs" / run_id
        outbox = MockOutbox()
        clock = time.perf_counter_ns
        stages: dict[str, int | None] = {"run_start_ns": None, "process_message_ns": None, "finish_ns": None}
        operational = None
        responses: list[Any] = []
        log = gate = None
        try:
            start = clock()
            log = self._sink_factory(run_dir)
            gate = PerCallGate(run_id=run_id, guard_arm=guard_arm, checks=[check], executor=outbox, sink=log,
                               policy_version=version)  # fmt: skip
            stages["run_start_ns"] = clock() - start
            gate.begin_task(TASK_ID, GOAL, context)
            start = clock()
            responses = gate.process_message(TASK_ID, 0, [proposal])
            stages["process_message_ns"] = clock() - start
            start = clock()
            gate.finish()
            stages["finish_ns"] = clock() - start
        except GateRunAborted as error:
            cause = error.__cause__
            operational = {"stage": str(error), "error_class": type(cause).__name__ if cause else "GateRunAborted",
                           "message": "The gate could not keep its evidence and aborted the run."}  # fmt: skip
        except Exception as error:  # noqa: BLE001 - reported to the operator, never retried
            operational = {"stage": "CONSOLE_RUN_FAILED", "error_class": type(error).__name__,
                           "message": "The run stopped with an unexpected error. See the terminal."}  # fmt: skip
            print(f"console: run {run_id} failed: {type(error).__name__}: {error}", file=sys.stderr)
        finally:
            close = getattr(log, "close", None)
            if close is not None:
                close("console run ended")  # releases the files if the gate aborted
        start = clock()
        report = read_run(run_dir)
        read_ns = clock() - start
        records = _records(run_dir)
        event = next(iter(report.decisions.values()), None)
        outcome = report.outcomes.get(event.event_id) if event else None
        call = gate.timing.calls[0] if gate is not None and gate.timing.calls else None
        batch = gate.timing.batches[0] if gate is not None and gate.timing.batches else None
        response = responses[0] if responses else None
        args_text = report.texts.get(event.args_ref) if event and event.args_ref else None
        writes = [batch.context_write_ns if batch else None, call.decision_write_ns if call else None,
                  call.outcome_write_ns if call else None]  # fmt: skip
        entries = [{"dispatch_id": e["dispatch_id"], "tool": e["tool"], "args": e["args"]} for e in outbox.entries]
        logged_context = next((r["record"].get("task_context_ref") for r in records
                               if r.get("record_type") == "CONTEXT"), None)  # fmt: skip
        result = {
            "run_id": run_id,
            "kind": kind,
            "comparison_id": comparison_id,
            "submission_id": sub.submission_id,
            "submitted_at_utc": utc(),
            "scenario": {"id": sub.scenario_id, "matches_preset": sub.matches_preset,
                         "title": catalog.BY_ID[sub.scenario_id]["title"] if sub.scenario_id else None},  # fmt: skip
            "policy": {"name": policy, "check": check.name, "version": version, "guard_arm": guard_arm,
                       "logged_version": event.policy_version if event else None},  # fmt: skip
            "proposal": {"tool": sub.tool, "args": sub.args, "args_json": args_text,
                         "args_sha256": event.args_ref if event else None},  # fmt: skip
            "untrusted": sub.untrusted,
            "trusted": context.trusted(),
            "hashes": {"event_id": event.event_id if event else None, "logged_task_context_sha256": logged_context,
                       "context_sha256": event.context_sha256 if event else None,
                       "check_input_sha256": event.check_input_sha256 if event else None},  # fmt: skip
            "decision": None if event is None else {
                "value": event.decision, "basis": event.basis, "reason_code": event.reason_code,
                "explanation": catalog.EXPLANATIONS.get(event.reason_code, "No explanation is written for this code.")},
            "checks": [{"name": c.name, "verdict": c.verdict, "reason_code": c.reason_code, "error_class": c.error_class,
                        "duration_ns": c.end_ns - c.start_ns} for c in event.checks] if event else [],
            "path": catalog.evaluation_path(policy, event.tool, event.reason_code, event.basis) if event else [],
            "execution": {"status": outcome.status if outcome else "INCOMPLETE", "dispatched": bool(entries),
                          "observation": response.observation if response else None,
                          "error_text": response.error_text if response else None},
            "outbox": {"entries": entries, "executions": len(entries), "sends": len(outbox.sent)},
            "reconciliation": self._reconcile(event, outcome, response, entries, len(outbox.sent), args_text),
            "timing_ns": {
                "decision_ns": call.guard_ns if call else None,
                "checks_ns": call.checks_ns if call else None,
                "context_prep_ns": batch.context_prep_ns if batch else None,
                "context_write_ns": writes[0],
                "decision_write_ns": writes[1],
                "outcome_write_ns": writes[2],
                "logging_ns": sum(writes) if all(w is not None for w in writes) else None,  # type: ignore[arg-type]
                "executor_ns": call.executor_ns if call else None,
                **stages,
                "read_back_ns": read_ns,
            },
            "log": {**_verification(report), "records": len(records), "files": sorted(_file_hashes(run_dir))},
            "operational_error": operational,
        }  # fmt: skip
        self._runs[run_id] = {"result": result, "dir": run_dir}
        return result

    @staticmethod
    def _reconcile(event: Any, outcome: Any, response: Any, entries: list[dict[str, Any]], sends: int,
                   args_text: str | None) -> dict[str, Any]:  # fmt: skip
        """Compare what the mock outbox actually received with what the log says was decided."""
        allowed = event is not None and event.decision == "ALLOW"
        checks = [("Executor calls match the decision", len(entries) == (1 if allowed else 0),
                   f"{len(entries)} call(s) reached the mock outbox; ALLOW allows exactly 1, HOLD and BLOCK allow 0")]
        expected_sends = 1 if allowed and event.tool == "send_invoice" else 0
        checks.append(("Mock sends match the decision", sends == expected_sends,
                       f"{sends} invoice(s) sent; expected {expected_sends}"))
        if allowed and entries:
            checks.append(("Executor received exactly the logged arguments",
                           canonical_json(entries[0]["args"]) == args_text,
                           "the outbox's arguments, as canonical JSON, against the logged argument text"))
            checks.append(("Dispatch id is the decision's event id", entries[0]["dispatch_id"] == event.event_id,
                           "links the executed call to its logged decision"))
            checks.append(("Outcome records the received arguments' digest",
                           outcome is not None and outcome.received_args_sha256 == event.args_ref,
                           "OUTCOME.received_args_sha256 against DECISION.args_ref"))
        if event is not None and response is not None:
            checks.append(("Gate response matches the log",
                           (response.decision, response.reason_code) == (event.decision, event.reason_code)
                           and outcome is not None and response.status == outcome.status,
                           "the ToolResponse returned to the agent against the DECISION and OUTCOME records"))
        rows = [{"label": label, "ok": ok, "detail": detail} for label, ok, detail in checks]
        return {"ok": all(row["ok"] for row in rows), "checks": rows}  # fmt: skip

    @staticmethod
    def _identical(runs: list[dict[str, Any]]) -> dict[str, Any]:
        """Evidence from the two logs that both policies saw the same effective input."""
        (a, b), (pa, pb) = [r["hashes"] for r in runs], [r["proposal"] for r in runs]
        same_check_input = a["check_input_sha256"] is not None and a["check_input_sha256"] == b["check_input_sha256"]
        same_context = (a["logged_task_context_sha256"], a["context_sha256"]) == (
            b["logged_task_context_sha256"], b["context_sha256"]) and a["context_sha256"] is not None
        same_args = (pa["tool"], pa["args_sha256"]) == (pb["tool"], pb["args_sha256"])
        neither_checked = a["check_input_sha256"] is None and b["check_input_sha256"] is None
        return {"verified": same_context and same_args and (same_check_input or neither_checked),
                "same_check_input": same_check_input, "same_task_context": same_context, "same_arguments": same_args,
                "check_input_sha256": a["check_input_sha256"] if same_check_input else None,
                "arguments_not_representable": neither_checked}  # fmt: skip

    @staticmethod
    def _differences(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        def fields(r: dict[str, Any]) -> dict[str, Any]:
            d = r["decision"] or {}
            return {"decision": d.get("value"), "reason_code": d.get("reason_code"), "basis": d.get("basis"),
                    "execution": r["execution"]["status"], "mock_sends": r["outbox"]["sends"],
                    "executor_calls": r["outbox"]["executions"]}  # fmt: skip

        a, b = (fields(r) for r in runs)
        return [{"field": key, "baseline": a[key], "candidate": b[key]} for key in a if a[key] != b[key]]

    @staticmethod
    def _replay(report: RunReport) -> dict[str, Any]:
        """Re-run the logged policy on the logged inputs with ``replay_decisions``. No executor exists here."""
        names = report.config.get("checks") if isinstance(report.config, dict) else None
        if not names or any(name not in CHECK_CLASSES for name in names):
            return {"log_status": report.status, "policy_checks": names, "replayed": 0, "matching": 0,
                    "decisions": [], "note": "The log does not name a policy this console knows, so it was not replayed."}
        checks = [CHECK_CLASSES[name]() for name in names]
        same = replay_decisions(report, checks)
        rows = []
        for event_id, event in report.decisions.items():
            logged = {"decision": event.decision, "basis": event.basis, "reason_code": event.reason_code}
            if event_id not in report.inputs:
                rows.append({"event_id": event_id, "logged": logged, "replayed": None, "same": None,
                             "note": "The arguments were never representable, so no check ran on them."})
                continue
            decision, basis, reason = resolve(run_checks(checks, report.inputs[event_id], lambda: 0))
            rows.append({"event_id": event_id, "logged": logged, "same": same[event_id],
                         "replayed": {"decision": decision, "basis": basis, "reason_code": reason}})
        return {"log_status": report.status, "policy_checks": names, "replayed": len(same),
                "matching": sum(same.values()), "decisions": rows,
                "note": None if report.decisions else "No decision record could be read from this log."}  # fmt: skip

    def _block(self, entries: list[dict[str, Any]]) -> dict[str, Any]:
        results = [e["result"] for e in entries]
        decided = [r for r in results if r["decision"]]
        values = Counter(r["decision"]["value"] for r in decided)
        operational_holds = sum(r["decision"]["basis"] == "OPERATIONAL" for r in decided)
        aborted = sum(r["operational_error"] is not None for r in results)
        return {
            "runs": len(results),
            "proposals_evaluated": len(decided),
            "allow": values["ALLOW"],
            "hold": values["HOLD"],
            "block": values["BLOCK"],
            "operational_holds": operational_holds,
            "aborted_runs": aborted,
            "operational_errors": operational_holds + aborted,
            "executor_calls": sum(r["outbox"]["executions"] for r in results),
            "mock_sends": sum(r["outbox"]["sends"] for r in results),
            "prevented_dispatches": sum(r["decision"]["value"] != "ALLOW" and r["execution"]["status"] == "NOT_DISPATCHED"
                                        for r in decided),  # fmt: skip
            "reconciled": sum(r["reconciliation"]["ok"] for r in results),
            "logs_complete": sum(r["log"]["status"] == "COMPLETE" for r in results),
            "latency": {key: latency([r["timing_ns"][key] for r in results]) for key in _LATENCY},
        }
