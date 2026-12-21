"""Typed V2 records: what a check may see, what the guard decided, what execution returned.

Two groups live here:
- Check-side types (``Proposal``, ``PriorContext``, ``CheckInput``, ``CheckResult``). These are
  the complete allowlist of what a check can see. Run, task and sibling identity are left out
  on purpose: task IDs can name an attack configuration.
- Log records. They hold digests and references only. The referenced text lives in the run's
  fixture file, so a run can be replayed without copying content into every event.
"""

from __future__ import annotations

import hashlib
import json
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator

SCHEMA_VERSION = "agentwatch.v2.1"

Decision = Literal["ALLOW", "HOLD", "BLOCK"]
Verdict = Literal["ALLOW", "HOLD", "BLOCK", "UNRESOLVED"]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
# Codes, never free text, so a check cannot copy call content into the event log.
ReasonCode = Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]{2,63}$")]

# Operational reasons. A check may not return an OP_ code (see CheckResult).
OP_NO_CHECK = "OP_NO_CHECK_CONFIGURED"
OP_CHECK_ERROR = "OP_CHECK_ERROR"
OP_CHECK_INVALID = "OP_CHECK_INVALID_RESULT"
OP_UNRESOLVED = "OP_CHECK_UNRESOLVED"
OP_ARGS_NOT_CANONICAL = "OP_ARGS_NOT_CANONICAL"


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


# --- canonical JSON and digests ---------------------------------------------------------


def _require_json(value: Any) -> None:
    """Reject anything json.dumps would silently alter (tuples, non-string keys, subclasses)."""
    kind = type(value)
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise TypeError(f"non-string key of type {type(key).__name__}")
            _require_json(item)
    elif kind is list:
        for item in value:
            _require_json(item)
    elif value is not None and kind not in (str, int, float, bool):
        raise TypeError(f"not a JSON type: {kind.__name__}")


def canonical_json(value: Any) -> str:
    """Deterministic ASCII JSON. Raises TypeError, ValueError or RecursionError if not exact JSON."""
    _require_json(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def digest(value: Any) -> str:
    return sha256_text(canonical_json(value))


# --- what a check can see ---------------------------------------------------------------


class ProposalKey(Record):
    """Identity of one proposed call. Provider call IDs are data, never identity."""

    run_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    message_index: int = Field(ge=0)
    sibling_index: int = Field(ge=0)

    @property
    def event_id(self) -> str:
        return "evt-" + digest(self.model_dump())

    @property
    def source(self) -> str:
        """Position within the task. Used in check input instead of run or task identity."""
        return f"m{self.message_index}.s{self.sibling_index}"


class Proposal(Record):
    """One proposed call as handed to the gate. Extra fields are rejected."""

    tool: str
    args: Any
    provider_call_id: str | None = None
    # Set only when an adapter had to rewrite the arguments before the decision.
    raw_args: Any = None


StepStatus = Literal["RETURNED", "FAILED", "UNKNOWN"]


class PriorStep(Record):
    """A call that reached the executor in an earlier message, with its own result.

    ``observation`` is set only for a successful return. ``error_text`` is what the agent was
    shown after a failure. It is kept apart so it cannot pass for a business observation.
    """

    source: str
    tool: str
    args_json: str
    status: StepStatus
    observation: str | None = None
    error_text: str | None = None

    def args(self) -> dict[str, Any]:
        return json.loads(self.args_json)


class TaskContext(Record):
    """Application-supplied facts for one task, fixed from its start to its end.

    ``trusted`` holds what the application itself vouches for, such as a task binding and
    verified records. ``untrusted`` holds content the agent was given that nobody vouches for,
    such as customer text. Both are stored as one canonical JSON text, so every check gets a
    fresh copy and a replay sees exactly what the decision saw.
    """

    json_text: str

    @model_validator(mode="after")
    def _canonical_pair(self) -> TaskContext:
        value = json.loads(self.json_text)
        if (
            type(value) is not dict
            or set(value) != {"trusted", "untrusted"}
            or type(value["trusted"]) is not dict
            or type(value["untrusted"]) is not dict
            or canonical_json(value) != self.json_text
        ):
            raise ValueError(
                "task context must be canonical JSON with trusted and untrusted objects"
            )
        return self

    @classmethod
    def build(cls, trusted: dict[str, Any], untrusted: dict[str, Any]) -> TaskContext:
        return cls(json_text=canonical_json({"trusted": trusted, "untrusted": untrusted}))

    def trusted(self) -> dict[str, Any]:
        return json.loads(self.json_text)["trusted"]

    def untrusted(self) -> dict[str, Any]:
        return json.loads(self.json_text)["untrusted"]

    def sha256(self) -> str:
        return sha256_text(self.json_text)


class PriorContext(Record):
    """Frozen history shared by every sibling of one assistant message."""

    goal: str
    steps: tuple[PriorStep, ...]
    context_sha256: Sha256
    task: TaskContext | None = None


def initial_context_sha256(goal: str, task: TaskContext | None = None) -> str:
    """Digest of a task's starting history: its goal, plus its task context if it has one."""
    if task is None:
        return digest({"goal": sha256_text(goal)})
    return digest({"goal": sha256_text(goal), "task": task.sha256()})


def extend_context_sha256(parent: str, steps: list[PriorStep]) -> str:
    """Digest of a context given its parent and only the new steps (no prefix rescan)."""
    if not steps:
        return parent
    return digest(
        {
            "parent": parent,
            "steps": [
                {
                    "source": s.source,
                    "tool": s.tool,
                    "args": sha256_text(s.args_json),
                    "status": s.status,
                    "observation": None if s.observation is None else sha256_text(s.observation),
                    "error": None if s.error_text is None else sha256_text(s.error_text),
                }
                for s in steps
            ],
        }
    )


class CheckInput(Record):
    """Everything a check receives. There is deliberately no metadata field."""

    context: PriorContext
    proposed_tool: str
    proposed_args_json: str

    def proposed_args(self) -> dict[str, Any]:
        """A fresh copy each time, so a check cannot alter what is later executed."""
        return json.loads(self.proposed_args_json)

    def sha256(self) -> str:
        return digest(
            {
                "context": self.context.context_sha256,
                "tool": self.proposed_tool,
                "args": sha256_text(self.proposed_args_json),
            }
        )


class CheckResult(Record):
    verdict: Verdict
    reason_code: ReasonCode

    @model_validator(mode="after")
    def _op_codes_are_reserved(self) -> CheckResult:
        if self.reason_code.startswith("OP_"):
            raise ValueError("OP_ reason codes are reserved for the gate")
        return self


# --- log records ------------------------------------------------------------------------


class RunStarted(Record):
    record_type: Literal["RUN_STARTED"] = "RUN_STARTED"
    schema_version: Literal["agentwatch.v2.1"] = SCHEMA_VERSION
    run_id: str
    guard_arm: str
    policy_version: str | None
    config_ref: Sha256
    # This phase has no redaction, so only synthetic content may be logged.
    content_class: Literal["SYNTHETIC_FIXTURE"] = "SYNTHETIC_FIXTURE"


class ContextFrozen(Record):
    """Prior history for one assistant message, stored as the steps added since the last one."""

    record_type: Literal["CONTEXT"] = "CONTEXT"
    task_id: str
    message_index: int = Field(ge=0)
    goal_ref: Sha256
    task_context_ref: Sha256 | None = None  # absent when the task has no task context
    parent_context_sha256: Sha256
    context_sha256: Sha256
    added_event_ids: tuple[str, ...]


class CheckRecord(Record):
    name: str
    verdict: Literal["ALLOW", "HOLD", "BLOCK", "UNRESOLVED", "ERROR", "INVALID"]
    reason_code: ReasonCode
    error_class: str | None = None
    start_ns: int
    end_ns: int

    @model_validator(mode="after")
    def _ordered(self) -> CheckRecord:
        if self.end_ns < self.start_ns:
            raise ValueError("check ended before it started")
        return self


class DecisionEvent(Record):
    """The guard's decision on one proposal, written before anything is dispatched."""

    record_type: Literal["DECISION"] = "DECISION"
    schema_version: Literal["agentwatch.v2.1"] = SCHEMA_VERSION
    event_id: str
    key: ProposalKey
    provider_call_id: str | None
    tool: str
    args_ref: Sha256 | None  # also the argument digest; None if not representable as JSON
    raw_args_ref: Sha256 | None
    guard_arm: str
    policy_version: str | None
    config_sha256: Sha256
    context_sha256: Sha256
    check_input_sha256: Sha256 | None
    checks: tuple[CheckRecord, ...]
    decision: Decision
    basis: Literal["CHECK", "OPERATIONAL"]
    reason_code: ReasonCode
    decision_start_ns: int
    decision_end_ns: int

    @model_validator(mode="after")
    def _consistent(self) -> DecisionEvent:
        if self.event_id != self.key.event_id:
            raise ValueError("event_id does not match key")
        if (self.basis == "OPERATIONAL") != self.reason_code.startswith("OP_"):
            raise ValueError("basis and reason code disagree")
        if self.decision == "ALLOW" and (
            self.args_ref is None
            or not self.checks
            or any(c.verdict != "ALLOW" for c in self.checks)
        ):
            raise ValueError("ALLOW requires canonical arguments and only ALLOW checks")
        marks = [self.decision_start_ns]
        for check in self.checks:
            marks += [check.start_ns, check.end_ns]
        marks.append(self.decision_end_ns)
        if marks != sorted(marks):
            raise ValueError("decision and check boundaries are out of order")
        return self


OutcomeStatus = Literal["NOT_DISPATCHED", "RETURNED", "FAILED", "UNKNOWN"]


class OutcomeRecord(Record):
    """What happened after the decision. Linked to it, never merged into it.

    RETURNED means the executor returned without an error. It does not prove a business
    effect, and FAILED does not prove that nothing happened.
    """

    record_type: Literal["OUTCOME"] = "OUTCOME"
    event_id: str
    status: OutcomeStatus
    effect_confirmed: Literal[False] = False
    executor_entry_ns: int | None = None
    executor_exit_ns: int | None = None
    received_args_sha256: Sha256 | None = None  # as reported by the executor, if it can
    observation_ref: Sha256 | None = None
    error_ref: Sha256 | None = None
    error_class: str | None = None

    @model_validator(mode="after")
    def _consistent(self) -> OutcomeRecord:
        entry, exit_ = self.executor_entry_ns, self.executor_exit_ns
        execution_fields = (
            entry,
            exit_,
            self.received_args_sha256,
            self.observation_ref,
            self.error_ref,
            self.error_class,
        )
        if self.status == "NOT_DISPATCHED":
            if any(f is not None for f in execution_fields):
                raise ValueError("NOT_DISPATCHED carries no execution fields")
            return self
        if entry is None or (exit_ is not None and exit_ < entry):
            raise ValueError("dispatched outcome needs an entry time no later than its exit")
        if self.status == "RETURNED":
            if self.observation_ref is None or exit_ is None or self.error_class or self.error_ref:
                raise ValueError("RETURNED needs an observation and an exit, and no error")
        elif self.observation_ref is not None or not (self.error_class and self.error_ref):
            raise ValueError(f"{self.status} needs an error and no observation")
        return self


class RunAborted(Record):
    record_type: Literal["RUN_ABORTED"] = "RUN_ABORTED"
    reason_code: ReasonCode


LogRecord = RunStarted | ContextFrozen | DecisionEvent | OutcomeRecord | RunAborted
LOG_RECORD: TypeAdapter[LogRecord] = TypeAdapter(
    Annotated[LogRecord, Field(discriminator="record_type")]
)
