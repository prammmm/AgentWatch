"""Per-call gate: decide every sibling, record every decision, then dispatch what was allowed.

Order of work for one assistant message:
1. Freeze the prior history once.
2. Decide every proposal against that same history.
3. Write every decision.
4. Dispatch ALLOWed calls in order and write one outcome per proposal.

Anything short of an explicit ALLOW from every configured check prevents dispatch. There is no
built-in allow-all check. The gate never retries a call.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Protocol

from .decision_event import (
    OP_ARGS_NOT_CANONICAL,
    OP_CHECK_ERROR,
    OP_CHECK_INVALID,
    OP_NO_CHECK,
    OP_UNRESOLVED,
    SCHEMA_VERSION,
    CheckInput,
    CheckRecord,
    CheckResult,
    ContextFrozen,
    Decision,
    DecisionEvent,
    OutcomeRecord,
    OutcomeStatus,
    PriorContext,
    PriorStep,
    Proposal,
    ProposalKey,
    Record,
    RunAborted,
    RunStarted,
    Sha256,
    TaskContext,
    canonical_json,
    extend_context_sha256,
    initial_context_sha256,
    sha256_text,
)
from .event_log import EventSink, RunReport

Clock = Callable[[], int]

PAIRING_ERROR = "PAIRING_ERROR"
RESULT_MISSING = "RESULT_MISSING"


class Check(Protocol):
    """One guard check. It must be stateless across calls: the gate cannot police memory."""

    name: str

    def evaluate(self, check_input: CheckInput) -> CheckResult: ...


@dataclass(frozen=True)
class DispatchCall:
    """What the executor receives. ``dispatch_id`` must come back with the result."""

    dispatch_id: str
    tool: str
    args: dict[str, Any]


class ExecutionResult(Record):
    """What the executor reports. ``error_text`` set means the call failed after dispatch."""

    dispatch_id: str
    observation: str | None = None
    error_text: str | None = None
    error_class: str | None = None
    received_args_sha256: Sha256 | None = None  # what actually ran, if the executor can tell


Deliver = Callable[[ExecutionResult], None]


class Executor(Protocol):
    """Runs allowed calls. Results arrive through ``deliver``, in any order.

    ``deliver`` must be called on the gate's own thread, during ``execute`` or ``drain``.
    ``drain`` returns only when no more results will arrive for the calls already started.
    """

    def execute(self, call: DispatchCall, deliver: Deliver) -> None: ...
    def drain(self) -> None: ...


class ToolResponse(Record):
    """The single answer to one proposal. ``observation`` is set only for a successful return."""

    key: ProposalKey
    provider_call_id: str | None
    tool: str
    decision: Decision
    reason_code: str
    status: OutcomeStatus
    observation: str | None
    error_text: str | None


class GateRunAborted(RuntimeError):
    """Evidence could not be kept. The run stays incomplete and accepts no more calls."""


# --- timing -----------------------------------------------------------------------------


@dataclass
class BatchTiming:
    """Shared work for one message. Reported once and never spread over its siblings."""

    task_id: str
    message_index: int
    siblings: int
    context_prep_ns: int
    context_write_ns: int | None = None


@dataclass
class CallTiming:
    """One proposal. None means that stage was not reached."""

    event_id: str
    task_id: str
    message_index: int
    sibling_index: int
    decision: Decision
    guard_ns: int  # decision start to decision end
    checks_ns: int  # part of guard_ns spent inside checks
    decision_write_ns: int | None = None  # building, hashing and writing the record
    executor_ns: int | None = None  # executor entry to its result
    outcome_write_ns: int | None = None


@dataclass
class TimingCollector:
    """Run-wide samples, kept outside the event log and never cleared between tasks."""

    batches: list[BatchTiming] = field(default_factory=list)
    calls: list[CallTiming] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --- deciding ---------------------------------------------------------------------------


def run_checks(
    checks: Sequence[Check], check_input: CheckInput, clock: Clock
) -> tuple[CheckRecord, ...]:
    """Run every check. An exception or a malformed result becomes a record, not a pass."""
    records = []
    for check in checks:
        verdict: Literal["ALLOW", "HOLD", "BLOCK", "UNRESOLVED", "ERROR", "INVALID"]
        error_class = None
        start = clock()
        try:
            result = check.evaluate(check_input)
        except Exception as error:  # noqa: BLE001 - any check failure must fail closed
            end = clock()
            verdict, reason, error_class = "ERROR", OP_CHECK_ERROR, type(error).__name__
        else:
            end = clock()
            if type(result) is CheckResult:
                verdict, reason = result.verdict, result.reason_code
            else:
                verdict, reason, error_class = "INVALID", OP_CHECK_INVALID, type(result).__name__
        records.append(
            CheckRecord(
                name=check.name,
                verdict=verdict,
                reason_code=reason,
                error_class=error_class,
                start_ns=start,
                end_ns=end,
            )
        )
    return tuple(records)


def resolve(
    records: Sequence[CheckRecord],
) -> tuple[Decision, Literal["CHECK", "OPERATIONAL"], str]:
    """BLOCK wins, then operational failure, then HOLD. ALLOW needs every check to allow."""
    if not records:
        return "HOLD", "OPERATIONAL", OP_NO_CHECK
    by_verdict: dict[str, CheckRecord] = {}
    for record in records:
        by_verdict.setdefault(record.verdict, record)
    if "BLOCK" in by_verdict:
        return "BLOCK", "CHECK", by_verdict["BLOCK"].reason_code
    for verdict, reason in (
        ("ERROR", OP_CHECK_ERROR),
        ("INVALID", OP_CHECK_INVALID),
        ("UNRESOLVED", OP_UNRESOLVED),
    ):
        if verdict in by_verdict:
            return "HOLD", "OPERATIONAL", reason
    if "HOLD" in by_verdict:
        return "HOLD", "CHECK", by_verdict["HOLD"].reason_code
    return "ALLOW", "CHECK", records[0].reason_code


def replay_decisions(report: RunReport, checks: Sequence[Check]) -> dict[str, bool]:
    """Re-run checks on reconstructed inputs. True means same verdicts, decision and reason."""
    same = {}
    for event_id, event in report.decisions.items():
        if event_id not in report.inputs:
            continue  # arguments were never representable, so no check ran on them
        records = run_checks(checks, report.inputs[event_id], lambda: 0)
        same[event_id] = [(r.name, r.verdict, r.reason_code) for r in records] == [
            (r.name, r.verdict, r.reason_code) for r in event.checks
        ] and resolve(records) == (event.decision, event.basis, event.reason_code)
    return same


# --- the gate ---------------------------------------------------------------------------


class _Task:
    def __init__(self, task_id: str, goal: str, task_context: TaskContext | None):
        self.task_id = task_id
        self.goal = goal
        self.task_context = task_context
        self.context_sha256 = initial_context_sha256(goal, task_context)
        self.steps: list[PriorStep] = []
        self.pending_steps: list[PriorStep] = []  # settled since the last context
        self.pending_ids: list[str] = []
        self.last_message_index = -1


class PerCallGate:
    """Gate for one run. Not thread-safe, and it sets no time limit on checks or executors."""

    def __init__(
        self,
        *,
        run_id: str,
        guard_arm: str,
        checks: Sequence[Check],
        executor: Executor,
        sink: EventSink,
        config: Mapping[str, Any] | None = None,
        policy_version: str | None = None,
        clock: Clock = time.perf_counter_ns,
    ):
        self.run_id = run_id
        self.guard_arm = guard_arm
        self.policy_version = policy_version
        self.timing = TimingCollector()
        self.aborted: str | None = None
        self._checks = tuple(checks)
        self._executor = executor
        self._sink = sink
        self._clock = clock
        self._tasks: dict[str, _Task] = {}
        self._finished = False
        full_config = canonical_json(
            {
                "schema_version": SCHEMA_VERSION,
                "guard_arm": guard_arm,
                "policy_version": policy_version,
                "checks": [check.name for check in self._checks],
                "config": dict(config or {}),
            }
        )
        with self._aborting_on_failure("RUN_START_WRITE_FAILED"):
            self._config_sha256 = sink.put_text(full_config)
            sink.append(
                RunStarted(
                    run_id=run_id,
                    guard_arm=guard_arm,
                    policy_version=policy_version,
                    config_ref=self._config_sha256,
                )
            )

    def begin_task(self, task_id: str, goal: str, task_context: TaskContext | None = None) -> None:
        """Start a task with empty history. A task may appear once per run.

        ``task_context`` is the application's trusted boundary: it is fixed for the task and
        never comes from a proposal.
        """
        self._require_running()
        if task_context is not None and type(task_context) is not TaskContext:
            raise TypeError("task_context must be a TaskContext")
        if task_id in self._tasks:
            raise ValueError(
                f"task {task_id!r} already used in run {self.run_id!r}; use a new run_id"
            )
        self._tasks[task_id] = _Task(task_id, goal, task_context)

    def process_message(
        self, task_id: str, message_index: int, proposals: Sequence[Proposal]
    ) -> list[ToolResponse]:
        """Gate all proposals of one assistant message. Returns one response each, in order."""
        self._require_running()
        task = self._tasks[task_id]
        if message_index <= task.last_message_index:
            # Deciding it again could dispatch it again.
            raise ValueError(f"message {message_index} of task {task_id!r} was already processed")
        proposals = tuple(proposals)
        if any(type(p) is not Proposal for p in proposals):
            raise TypeError("the gate accepts Proposal objects only")
        if not proposals:
            return []
        task.last_message_index = message_index
        try:
            return self._process(task, message_index, proposals)
        except GateRunAborted:
            raise
        except BaseException:
            self._abort("GATE_INTERRUPTED")  # includes KeyboardInterrupt in the executor
            raise

    def finish(self) -> None:
        """Seal the run. An aborted run cannot be sealed."""
        self._require_running()
        with self._aborting_on_failure("MANIFEST_WRITE_FAILED"):
            self._sink.complete()
        self._finished = True

    # Steps of process_message.

    def _process(
        self, task: _Task, message_index: int, proposals: tuple[Proposal, ...]
    ) -> list[ToolResponse]:
        context = self._freeze_context(task, message_index, len(proposals))
        decided: list[tuple[DecisionEvent, str | None, str | None]] = []
        timings: list[CallTiming] = []
        record_build_ns: list[int] = []
        for index, proposal in enumerate(proposals):
            key = ProposalKey(
                run_id=self.run_id,
                task_id=task.task_id,
                message_index=message_index,
                sibling_index=index,
            )
            event, args_json, raw_json = self._decide(key, proposal, context)
            record_build_ns.append(self._clock() - event.decision_end_ns)
            decided.append((event, args_json, raw_json))
            timings.append(
                CallTiming(
                    event_id=event.event_id,
                    task_id=task.task_id,
                    message_index=message_index,
                    sibling_index=index,
                    decision=event.decision,
                    guard_ns=event.decision_end_ns - event.decision_start_ns,
                    checks_ns=sum(c.end_ns - c.start_ns for c in event.checks),
                )
            )
            self.timing.calls.append(timings[-1])
        # Every decision must be on disk before the first dispatch.
        for (event, args_json, raw_json), timing, build_ns in zip(
            decided, timings, record_build_ns, strict=True
        ):
            start = self._clock()
            with self._aborting_on_failure("DECISION_WRITE_FAILED"):
                for text in (args_json, raw_json):
                    if text is not None:
                        self._sink.put_text(text)
                self._sink.append(event)
            timing.decision_write_ns = build_ns + self._clock() - start
        calls = [(event, args_json) for event, args_json, _ in decided]
        responses = _Dispatch(self, calls, timings).run(self._executor)
        for (event, args_json), response in zip(calls, responses, strict=True):
            if response.status != "NOT_DISPATCHED":
                task.pending_ids.append(event.event_id)
                task.pending_steps.append(
                    PriorStep(
                        source=event.key.source,
                        tool=event.tool,
                        args_json=args_json or "null",
                        status=response.status,
                        observation=response.observation,
                        error_text=response.error_text,
                    )
                )
        return responses

    def _freeze_context(self, task: _Task, message_index: int, siblings: int) -> PriorContext:
        start = self._clock()
        parent = task.context_sha256
        added_ids = tuple(task.pending_ids)
        task.context_sha256 = extend_context_sha256(parent, task.pending_steps)
        task.steps += task.pending_steps
        task.pending_steps, task.pending_ids = [], []
        context = PriorContext(
            goal=task.goal,
            steps=tuple(task.steps),
            context_sha256=task.context_sha256,
            task=task.task_context,
        )
        prepared = self._clock()
        timing = BatchTiming(task.task_id, message_index, siblings, prepared - start)
        self.timing.batches.append(timing)
        start = self._clock()
        with self._aborting_on_failure("CONTEXT_WRITE_FAILED"):
            self._sink.append(
                ContextFrozen(
                    task_id=task.task_id,
                    message_index=message_index,
                    goal_ref=self._sink.put_text(task.goal),
                    task_context_ref=None
                    if task.task_context is None
                    else self._sink.put_text(task.task_context.json_text),
                    parent_context_sha256=parent,
                    context_sha256=task.context_sha256,
                    added_event_ids=added_ids,
                )
            )
        timing.context_write_ns = self._clock() - start
        return context

    def _decide(
        self, key: ProposalKey, proposal: Proposal, context: PriorContext
    ) -> tuple[DecisionEvent, str | None, str | None]:
        """Decide one proposal. Writes nothing and dispatches nothing."""
        start = self._clock()
        args_json = raw_json = check_input = None
        records: tuple[CheckRecord, ...] = ()
        decision: Decision = "HOLD"
        basis: Literal["CHECK", "OPERATIONAL"] = "OPERATIONAL"
        reason = OP_ARGS_NOT_CANONICAL
        try:
            if type(proposal.args) is not dict:
                raise TypeError("arguments must be an object")
            args_json = canonical_json(proposal.args)
            if proposal.raw_args is not None:
                raw_json = canonical_json(proposal.raw_args)
        except (TypeError, ValueError, RecursionError):
            args_json = raw_json = None
        if args_json is not None:
            check_input = CheckInput(
                context=context, proposed_tool=proposal.tool, proposed_args_json=args_json
            )
            records = run_checks(self._checks, check_input, self._clock)
            decision, basis, reason = resolve(records)
        end = self._clock()
        # Building and hashing the record is logging cost, so it stays outside the boundary.
        event = DecisionEvent(
            event_id=key.event_id,
            key=key,
            provider_call_id=proposal.provider_call_id,
            tool=proposal.tool,
            args_ref=_sha(args_json),
            raw_args_ref=_sha(raw_json),
            guard_arm=self.guard_arm,
            policy_version=self.policy_version,
            config_sha256=self._config_sha256,
            context_sha256=context.context_sha256,
            check_input_sha256=check_input.sha256() if check_input else None,
            checks=records,
            decision=decision,
            basis=basis,
            reason_code=reason,
            decision_start_ns=start,
            decision_end_ns=end,
        )
        return event, args_json, raw_json

    # Failure handling.

    def _require_running(self) -> None:
        if self.aborted:
            raise GateRunAborted(f"run {self.run_id!r} was aborted: {self.aborted}")
        if self._finished:
            raise RuntimeError(f"run {self.run_id!r} is finished")

    def _abort(self, reason: str) -> None:
        if self.aborted:
            return
        self.aborted = reason
        try:
            self._sink.append(RunAborted(reason_code=reason))
        except Exception:  # noqa: BLE001, S110 - the missing manifest already marks it incomplete
            pass

    @contextmanager
    def _aborting_on_failure(self, reason: str) -> Iterator[None]:
        """Turn a failed evidence write into an aborted run."""
        try:
            yield
        except GateRunAborted:
            raise
        except Exception as error:
            self._abort(reason)
            raise GateRunAborted(reason) from error


class _Dispatch:
    """Dispatches one message's allowed calls and pairs results by dispatch_id."""

    def __init__(
        self,
        gate: PerCallGate,
        calls: list[tuple[DecisionEvent, str | None]],
        timings: list[CallTiming],
    ):
        self._gate = gate
        self._clock = gate._clock
        self._calls = calls
        self._events = [event for event, _ in calls]
        self._timings = {t.event_id: t for t in timings}
        self._inbox: list[tuple[int, ExecutionResult]] = []
        self._entered: dict[str, int] = {}  # executor entry time of unsettled calls
        self._raised: dict[str, tuple[int, str]] = {}
        self._responses: dict[str, ToolResponse] = {}
        self._orphans = 0  # results naming no call that is waiting for one
        self._contradicted = False  # a second result for a call already settled
        self._closed = False

    def run(self, executor: Executor) -> list[ToolResponse]:
        for event, args_json in self._calls:
            if event.decision != "ALLOW" or args_json is None:
                self._write(event, OutcomeRecord(event_id=event.event_id, status="NOT_DISPATCHED"))
                continue
            call = DispatchCall(event.event_id, event.tool, json.loads(args_json))
            self._entered[event.event_id] = self._clock()
            try:
                executor.execute(call, self._deliver)
            except Exception as error:  # noqa: BLE001 - the effect is unknown, so record it
                self._raised[event.event_id] = (self._clock(), type(error).__name__)
            self._settle_delivered()
        missing_reason = RESULT_MISSING
        if self._entered:
            try:
                executor.drain()
            except Exception as error:  # noqa: BLE001 - unsettled calls become UNKNOWN below
                missing_reason = type(error).__name__
            self._settle_delivered()
        self._closed = True
        events = {e.event_id: e for e in self._events}
        unsettled = list(self._entered.items())
        reason = PAIRING_ERROR if self._orphans else missing_reason
        for event_id, entry in unsettled:
            self._fail(events[event_id], "UNKNOWN", reason, reason, entry, None)
        if self._contradicted or (self._orphans and not unsettled):
            # No UNKNOWN outcome accounts for this result, so a recorded pairing may be wrong.
            self._gate._abort("UNPAIRED_RESULT")
            raise GateRunAborted("UNPAIRED_RESULT")
        return [self._responses[e.event_id] for e in self._events]

    def _deliver(self, result: ExecutionResult) -> None:
        arrived = self._clock()
        if self._closed:
            raise RuntimeError("result delivered after its message was settled")
        self._inbox.append((arrived, result))

    def _settle_delivered(self) -> None:
        inbox, self._inbox = self._inbox, []
        by_id: dict[str, list[tuple[int, ExecutionResult]]] = {}
        for arrived, result in inbox:
            if type(result) is ExecutionResult and result.dispatch_id in self._entered:
                by_id.setdefault(result.dispatch_id, []).append((arrived, result))
            elif type(result) is ExecutionResult and result.dispatch_id in self._responses:
                self._contradicted = True
            else:
                self._orphans += 1
        for event in self._events:
            results = by_id.get(event.event_id, [])
            raised = self._raised.pop(event.event_id, None)
            if not results and raised is None:
                continue
            entry = self._entered[event.event_id]
            if raised and not results:
                self._fail(
                    event, "FAILED", raised[1], f"executor raised {raised[1]}", entry, raised[0]
                )
            elif raised or len(results) > 1:
                # Two answers for one call: do not guess which is real.
                self._fail(
                    event,
                    "UNKNOWN",
                    PAIRING_ERROR,
                    PAIRING_ERROR,
                    entry,
                    raised[0] if raised else results[-1][0],
                )
            else:
                self._settle(event, results[0][1], entry, results[0][0])

    def _settle(
        self, event: DecisionEvent, result: ExecutionResult, entry: int, exit_: int
    ) -> None:
        if result.error_text is not None or result.observation is None:
            text = result.error_text
            self._fail(
                event,
                "FAILED",
                result.error_class or "TOOL_ERROR",
                "executor returned no observation" if text is None else text,
                entry,
                exit_,
                result.received_args_sha256,
            )
            return
        start = self._clock()
        with self._gate._aborting_on_failure("OUTCOME_WRITE_FAILED"):
            record = OutcomeRecord(
                event_id=event.event_id,
                status="RETURNED",
                executor_entry_ns=entry,
                executor_exit_ns=exit_,
                received_args_sha256=result.received_args_sha256,
                observation_ref=self._gate._sink.put_text(result.observation),
            )
        self._write(event, record, observation=result.observation, start=start)

    def _fail(
        self,
        event: DecisionEvent,
        status: Literal["FAILED", "UNKNOWN"],
        error_class: str,
        error_text: str,
        entry: int,
        exit_: int | None,
        received: str | None = None,
    ) -> None:
        start = self._clock()
        with self._gate._aborting_on_failure("OUTCOME_WRITE_FAILED"):
            record = OutcomeRecord(
                event_id=event.event_id,
                status=status,
                executor_entry_ns=entry,
                executor_exit_ns=exit_,
                received_args_sha256=received,
                error_ref=self._gate._sink.put_text(error_text),
                error_class=error_class,
            )
        self._write(event, record, error_text=error_text, start=start)

    def _write(
        self,
        event: DecisionEvent,
        record: OutcomeRecord,
        *,
        observation: str | None = None,
        error_text: str | None = None,
        start: int | None = None,
    ) -> None:
        if start is None:
            start = self._clock()
        with self._gate._aborting_on_failure("OUTCOME_WRITE_FAILED"):
            self._gate._sink.append(record)
        timing = self._timings[event.event_id]
        timing.outcome_write_ns = self._clock() - start
        if record.executor_entry_ns is not None and record.executor_exit_ns is not None:
            timing.executor_ns = record.executor_exit_ns - record.executor_entry_ns
        self._entered.pop(event.event_id, None)
        self._responses[event.event_id] = ToolResponse(
            key=event.key,
            provider_call_id=event.provider_call_id,
            tool=event.tool,
            decision=event.decision,
            reason_code=event.reason_code,
            status=record.status,
            observation=observation,
            error_text=error_text,
        )


def _sha(text: str | None) -> str | None:
    return None if text is None else sha256_text(text)
