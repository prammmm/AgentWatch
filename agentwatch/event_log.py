"""Append-only, hash-chained run log, plus the reader that verifies and reconstructs it.

A run directory holds three files:
- ``events.jsonl``: chained records (digests, codes and timings; no call content).
- ``fixtures.jsonl``: the referenced text, keyed by SHA-256. Synthetic content only.
- ``manifest.json``: final record count and chain head, written only by ``complete()``.

What the chain proves: edits, reordering, removal inside the file, and (with the manifest) a
missing tail are detected. What it does not prove: who wrote the run. Anyone able to rewrite
all three files can produce a valid chain, because nothing is signed or stored elsewhere.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, ValidationError

from .decision_event import (
    LOG_RECORD,
    SCHEMA_VERSION,
    CheckInput,
    ContextFrozen,
    DecisionEvent,
    LogRecord,
    OutcomeRecord,
    PriorContext,
    PriorStep,
    RunAborted,
    RunStarted,
    TaskContext,
    canonical_json,
    digest,
    extend_context_sha256,
    initial_context_sha256,
    sha256_text,
)

GENESIS = "0" * 64
EVENTS, FIXTURES, MANIFEST = "events.jsonl", "fixtures.jsonl", "manifest.json"


class EventSink(Protocol):
    """Where the gate writes evidence. Any exception means the write cannot be trusted."""

    def put_text(self, text: str) -> str: ...
    def append(self, record: LogRecord) -> None: ...
    def complete(self) -> None: ...


class EventLogError(RuntimeError):
    """The log refused a write, or an earlier write failed."""


class RunManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    schema_version: str
    run_id: str
    record_count: int
    chain_head: str


class EventLog:
    """Writes one run. Refuses to open a directory that already holds a run."""

    def __init__(self, run_dir: Path, *, fsync: bool = True):
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self._fsync = fsync
        self._events = open(self.run_dir / EVENTS, "xb")  # noqa: SIM115 - held for the run
        try:
            self._fixtures = open(self.run_dir / FIXTURES, "xb")  # noqa: SIM115
        except BaseException:
            self._events.close()
            raise
        self._stored: set[str] = set()
        self._seq = 0
        self._head = GENESIS
        self._run_id: str | None = None
        self._closed_reason: str | None = None

    def put_text(self, text: str) -> str:
        ref = sha256_text(text)
        if ref not in self._stored:
            self._write(self._fixtures, canonical_json({"sha256": ref, "text": text}))
            self._stored.add(ref)
        return ref

    def append(self, record: LogRecord) -> None:
        body = {"seq": self._seq, "prev_hash": self._head, "record": record.model_dump(mode="json")}
        record_hash = digest(body)
        self._write(self._events, canonical_json(body | {"record_hash": record_hash}))
        self._seq += 1
        self._head = record_hash
        if isinstance(record, RunStarted):
            self._run_id = record.run_id

    def complete(self) -> None:
        """Seal a finished run by storing its length and chain head outside the event file."""
        self._require_open()
        manifest = RunManifest(
            schema_version=SCHEMA_VERSION,
            run_id=self._run_id or "",
            record_count=self._seq,
            chain_head=self._head,
        )
        with open(self.run_dir / MANIFEST, "xb") as handle:
            self._write(handle, canonical_json(manifest.model_dump()))
        self.close("run completed")

    def close(self, reason: str = "closed") -> None:
        self._closed_reason = self._closed_reason or reason
        self._events.close()
        self._fixtures.close()

    def _require_open(self) -> None:
        if self._closed_reason:
            raise EventLogError(f"event log is not writable: {self._closed_reason}")

    def _write(self, handle: Any, line: str) -> None:
        self._require_open()
        try:
            handle.write(line.encode("ascii") + b"\n")
            handle.flush()
            if self._fsync:
                os.fsync(handle.fileno())
        except BaseException:
            # The file may now end in a partial line, so nothing more may follow it.
            self._closed_reason = "an earlier write failed"
            raise


# --- reading back -----------------------------------------------------------------------


@dataclass(frozen=True)
class Issue:
    code: str
    seq: int | None
    detail: str = ""


@dataclass
class RunReport:
    """Result of reading a run. ``issues`` break integrity; ``gaps`` make it incomplete."""

    run_id: str | None = None
    config: Any = None
    issues: list[Issue] = field(default_factory=list)
    gaps: list[Issue] = field(default_factory=list)
    decisions: dict[str, DecisionEvent] = field(default_factory=dict)
    outcomes: dict[str, OutcomeRecord] = field(default_factory=dict)
    # Reconstructed only from records that precede each decision in the file.
    inputs: dict[str, CheckInput] = field(default_factory=dict)
    texts: dict[str, str] = field(default_factory=dict)

    @property
    def status(self) -> Literal["COMPLETE", "INCOMPLETE", "INVALID"]:
        if self.issues:
            return "INVALID"
        return "INCOMPLETE" if self.gaps else "COMPLETE"

    def outcome_of(self, event_id: str) -> str:
        """Outcome status, or INCOMPLETE. ALLOW alone never counts as execution."""
        outcome = self.outcomes.get(event_id)
        return outcome.status if outcome else "INCOMPLETE"

    def counts(self) -> dict[str, int]:
        decided = Counter(d.decision for d in self.decisions.values())
        ended = Counter(self.outcome_of(e) for e in self.decisions)
        return {
            "decisions": len(self.decisions),
            **{d: decided[d] for d in ("ALLOW", "HOLD", "BLOCK")},
            **{
                s: ended[s]
                for s in ("RETURNED", "FAILED", "UNKNOWN", "NOT_DISPATCHED", "INCOMPLETE")
            },
        }


class _TaskState:
    def __init__(
        self, goal_ref: str, task_ref: str | None, task: TaskContext | None, context_sha256: str
    ):
        self.goal_ref = goal_ref
        self.task_ref = task_ref
        self.task = task
        self.context_sha256 = context_sha256
        self.steps: list[PriorStep] = []
        self.message_index = -1
        self.context: PriorContext | None = None
        self.batch: list[DecisionEvent] = []  # decisions made under the current context
        self.dispatching = False


def read_run(run_dir: Path) -> RunReport:
    """Verify a run directory and reconstruct every check input. Never raises on bad content."""
    return _Reader(Path(run_dir)).read()


class _Reader:
    def __init__(self, run_dir: Path):
        self.run_dir = run_dir
        self.report = RunReport()
        self.tasks: dict[str, _TaskState] = {}
        self.started: RunStarted | None = None
        self.aborted = False
        self.seq: int | None = None

    def read(self) -> RunReport:
        self._read_fixtures()
        count, head = self._read_events()
        self.seq = None
        for event_id in self.report.decisions:
            if event_id not in self.report.outcomes:
                self._gap("MISSING_OUTCOME", event_id)
        self._read_manifest(count, head)
        return self.report

    def _issue(self, code: str, detail: str = "") -> None:
        self.report.issues.append(Issue(code, self.seq, detail))

    def _gap(self, code: str, detail: str = "") -> None:
        self.report.gaps.append(Issue(code, self.seq, detail))

    def _lines(self, name: str) -> list[bytes]:
        try:
            data = (self.run_dir / name).read_bytes()
        except OSError as error:
            self._issue("UNREADABLE_FILE", f"{name}: {type(error).__name__}")
            return []
        lines = data.split(b"\n")
        if lines.pop() != b"":
            self._issue("TRUNCATED_LAST_LINE", name)
        return lines

    def _read_fixtures(self) -> None:
        for number, line in enumerate(self._lines(FIXTURES)):
            try:
                entry = json.loads(line)
                ref, text = entry["sha256"], entry["text"]
                valid = sha256_text(text) == ref and canonical_json(entry).encode() == line
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                valid = False
            if valid:
                self.report.texts[ref] = text
            else:
                self._issue("FIXTURE_CORRUPT", f"line {number}")

    def _read_events(self) -> tuple[int, str | None]:
        previous: str | None = GENESIS
        lines = self._lines(EVENTS)
        for self.seq, line in enumerate(lines):
            try:
                envelope = json.loads(line)
                stored_hash = envelope.pop("record_hash")
                record = LOG_RECORD.validate_json(json.dumps(envelope["record"]))
                canonical = canonical_json(envelope | {"record_hash": stored_hash}).encode()
                seq, prev_hash = envelope["seq"], envelope["prev_hash"]
                fields_ok = set(envelope) == {"seq", "prev_hash", "record"}
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
                self._issue("MALFORMED_RECORD", type(error).__name__)
                previous = None  # cannot judge the next link
                continue
            if not fields_ok or canonical != line:
                self._issue("NON_CANONICAL_RECORD")
            if digest(envelope) != stored_hash:
                self._issue("RECORD_HASH_MISMATCH")
            if seq != self.seq:
                self._issue("SEQUENCE_MISMATCH", f"stored {seq}")
            if previous is not None and prev_hash != previous:
                self._issue("CHAIN_LINK_MISMATCH")
            previous = stored_hash
            self._apply(record)
        return len(lines), previous

    def _read_manifest(self, count: int, head: str | None) -> None:
        path = self.run_dir / MANIFEST
        if not path.exists():
            self._gap("NO_MANIFEST")
            return
        try:
            manifest = RunManifest.model_validate_json(path.read_bytes())
        except (OSError, ValidationError) as error:
            self._issue("MANIFEST_CORRUPT", type(error).__name__)
            return
        if manifest.run_id != self.report.run_id:
            self._issue("MANIFEST_RUN_MISMATCH")
        if count < manifest.record_count:
            self._issue("MISSING_TAIL", f"{manifest.record_count - count} record(s)")
        elif count > manifest.record_count:
            self._issue("EXTRA_RECORDS", f"{count - manifest.record_count} record(s)")
        elif head != manifest.chain_head:
            self._issue("CHAIN_HEAD_MISMATCH")

    # One handler per record type. Each uses only state built from earlier records.

    def _apply(self, record: LogRecord) -> None:
        if self.aborted:
            self._issue("RECORD_AFTER_ABORT")
        if isinstance(record, RunStarted):
            if self.started or self.seq != 0:
                self._issue("INVALID_TRANSITION", "RUN_STARTED must be first and unique")
            self.started = record
            self.report.run_id = record.run_id
            try:
                self.report.config = json.loads(self._text(record.config_ref) or "null")
            except ValueError:
                self._issue("FIXTURE_CORRUPT", "run configuration is not JSON")
            return
        if self.started is None:
            self._issue("INVALID_TRANSITION", "record before RUN_STARTED")
        if isinstance(record, ContextFrozen):
            self._context(record)
        elif isinstance(record, DecisionEvent):
            self._decision(record)
        elif isinstance(record, OutcomeRecord):
            self._outcome(record)
        elif isinstance(record, RunAborted):
            self.aborted = True
            self._gap("RUN_ABORTED", record.reason_code)

    def _text(self, ref: str | None) -> str | None:
        if ref is None:
            return None
        if ref not in self.report.texts:
            self._issue("FIXTURE_MISSING", ref)
        return self.report.texts.get(ref)

    def _context(self, record: ContextFrozen) -> None:
        goal = self._text(record.goal_ref) or ""
        task = self.tasks.get(record.task_id)
        if task is None:
            task_context = self._task_context(record.task_context_ref)
            task = _TaskState(
                record.goal_ref,
                record.task_context_ref,
                task_context,
                initial_context_sha256(goal, task_context),
            )
            self.tasks[record.task_id] = task
        if (
            record.message_index <= task.message_index
            or record.goal_ref != task.goal_ref
            or record.task_context_ref != task.task_ref
        ):
            self._issue(
                "DUPLICATE_IDENTITY",
                "context repeats a message or changes the goal or task context",
            )
        if any(d.event_id not in self.report.outcomes for d in task.batch):
            self._issue("INVALID_TRANSITION", "new context before the previous batch settled")
        new_steps = [s for s in map(self._step, task.batch) if s is not None]
        task.steps += new_steps
        added = tuple(
            d.event_id
            for d in task.batch
            if self.report.outcome_of(d.event_id) in ("RETURNED", "FAILED", "UNKNOWN")
        )
        expected = extend_context_sha256(task.context_sha256, new_steps)
        if (record.parent_context_sha256, record.context_sha256, record.added_event_ids) != (
            task.context_sha256,
            expected,
            added,
        ):
            self._issue("CONTEXT_MISMATCH", "history does not follow from earlier outcomes")
        task.context_sha256 = expected
        task.message_index = record.message_index
        task.context = PriorContext(
            goal=goal, steps=tuple(task.steps), context_sha256=expected, task=task.task
        )
        task.batch, task.dispatching = [], False

    def _task_context(self, ref: str | None) -> TaskContext | None:
        text = self._text(ref)
        if text is None:
            return None
        try:
            return TaskContext(json_text=text)
        except ValueError:
            self._issue("FIXTURE_CORRUPT", "task context is not a valid TaskContext")
            return None

    def _step(self, event: DecisionEvent) -> PriorStep | None:
        outcome = self.report.outcomes.get(event.event_id)
        if outcome is None or outcome.status == "NOT_DISPATCHED":
            return None
        return PriorStep(
            source=event.key.source,
            tool=event.tool,
            args_json=self._text(event.args_ref) or "null",
            status=outcome.status,
            observation=self._text(outcome.observation_ref),
            error_text=self._text(outcome.error_ref),
        )

    def _decision(self, event: DecisionEvent) -> None:
        if event.event_id in self.report.decisions:
            self._issue("DUPLICATE_IDENTITY", event.event_id)
            return
        self.report.decisions[event.event_id] = event
        if self.started and (
            event.key.run_id,
            event.config_sha256,
            event.guard_arm,
            event.policy_version,
        ) != (
            self.started.run_id,
            self.started.config_ref,
            self.started.guard_arm,
            self.started.policy_version,
        ):
            self._issue("RUN_BINDING_MISMATCH", event.event_id)
        self._text(event.raw_args_ref)
        task = self.tasks.get(event.key.task_id)
        if task is None or task.context is None or task.message_index != event.key.message_index:
            self._issue("INVALID_TRANSITION", "decision without its context")
            return
        if task.dispatching:
            self._issue("INVALID_TRANSITION", "decision after its batch began to settle")
        if event.key.sibling_index != len(task.batch):
            self._issue("SIBLING_GAP", event.event_id)
        task.batch.append(event)
        if event.context_sha256 != task.context.context_sha256:
            self._issue("CONTEXT_MISMATCH", event.event_id)
        args_json = self._text(event.args_ref)
        if args_json is None:
            return
        rebuilt = CheckInput(
            context=task.context, proposed_tool=event.tool, proposed_args_json=args_json
        )
        if rebuilt.sha256() != event.check_input_sha256:
            self._issue("CHECK_INPUT_MISMATCH", event.event_id)
        self.report.inputs[event.event_id] = rebuilt

    def _outcome(self, record: OutcomeRecord) -> None:
        event = self.report.decisions.get(record.event_id)
        if event is None:
            self._issue("ORPHAN_OUTCOME", record.event_id)
            return
        if record.event_id in self.report.outcomes:
            self._issue("DUPLICATE_OUTCOME", record.event_id)
            return
        self.report.outcomes[record.event_id] = record
        self._text(record.observation_ref)
        self._text(record.error_ref)
        task = self.tasks.get(event.key.task_id)
        if task is not None:
            task.dispatching = True
        if record.status == "UNKNOWN":
            self._gap("UNKNOWN_OUTCOME", record.event_id)
        if (record.status == "NOT_DISPATCHED") == (event.decision == "ALLOW"):
            self._issue("INVALID_TRANSITION", f"{event.decision} -> {record.status}")
        if (
            record.executor_entry_ns is not None
            and record.executor_entry_ns < event.decision_end_ns
        ):
            self._issue("INVALID_TRANSITION", "executor entered before the decision ended")
        if record.received_args_sha256 not in (None, event.args_ref):
            self._issue("EXECUTED_ARGS_DIFFER", record.event_id)
