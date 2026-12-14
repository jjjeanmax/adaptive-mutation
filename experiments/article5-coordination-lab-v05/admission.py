"""Local defensive decision coordination for Article 5.

This module contains no network client, attack agent or remote command runner.
It coordinates a finite catalogue of increments to local configuration facts.
The authoritative task state, configuration pointer and execution-slot registry
share one RLock.  A server may read the pointer through ``read_fact`` under the
same lock.  A later remote operation would NOT inherit this local guarantee.

The selector is supplied by the caller and must be pure.  Its additional inputs
must be read through SelectionInput.facts so their versions enter the ticket's
read set.  Raw wall-clock time must not be used by that callback: time-dependent
eligibility belongs in TimeWindow/Forecast, which the coordinator rechecks for
ALL candidates, including an unselected candidate.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, fields, is_dataclass, replace
from decimal import Decimal
from fractions import Fraction
import hashlib
import json
import math
import threading
import time
from types import MappingProxyType
from typing import Any, Literal


Number = int | float | str | Decimal | Fraction
Vector = tuple[Number, Number, Number, Number]


def _fraction(value: Number) -> Fraction:
    if isinstance(value, bool) or not isinstance(value, (int, float, str, Decimal, Fraction)):
        raise ValueError("a finite numeric value is required")
    try:
        result = value if isinstance(value, Fraction) else Fraction(str(value))
        if not math.isfinite(float(result)):
            raise ValueError("non-finite")
        return result
    except (ValueError, TypeError, ZeroDivisionError, OverflowError) as error:
        raise ValueError("a finite numeric value is required") from error


def _integer(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{label} must be an integer >= {minimum}")
    return value


def _freeze(value: Any) -> Any:
    """Prevent a caller from changing a fact without incrementing its version."""
    if value is None or type(value) in (str, bool, int):
        return value
    if isinstance(value, (float, Decimal, Fraction)):
        _fraction(value)
        return value
    if isinstance(value, (TimeWindow, Forecast, BudgetWindow, ServiceLimits)):
        return value
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("fact mapping keys must be strings")
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (tuple, list)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze(item) for item in value)
    raise TypeError(f"unsupported mutable or opaque fact type: {type(value).__name__}")


def _plain(value: Any) -> Any:
    """Stable JSON form, preserving distinctions important to ticket identity."""
    if value is None or type(value) in (str, bool, int, float):
        return value
    if isinstance(value, (Decimal, Fraction)):
        return {"numeric_type": type(value).__name__, "value": str(value)}
    if is_dataclass(value):
        return {field.name: _plain(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_plain(item) for item in value), key=lambda x: json.dumps(x, sort_keys=True))
    raise TypeError(f"not serializable: {type(value).__name__}")


def to_jsonable(value: Any) -> Any:
    """Public conversion for experiment journals, without changing stored facts."""
    return _plain(value)


def _digest(value: Any) -> str:
    payload = json.dumps(_plain(value), ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _strict_equal(actual: Any, expected: Any) -> bool:
    # In particular, numeric 1 must not stand in for a verified Boolean True.
    if isinstance(expected, bool):
        return type(actual) is bool and actual is expected
    if actual is None:
        return False
    return _digest(actual) == _digest(expected)


@dataclass(frozen=True)
class TimeWindow:
    """Inclusive limits on the coordinator's one local monotonic clock."""

    not_before_ns: int | None = None
    expires_ns: int | None = None

    def __post_init__(self) -> None:
        if self.not_before_ns is not None:
            _integer(self.not_before_ns, "not_before_ns")
        if self.expires_ns is not None:
            _integer(self.expires_ns, "expires_ns")
        if (self.not_before_ns is not None and self.expires_ns is not None
                and self.not_before_ns > self.expires_ns):
            raise ValueError("time window ends before it starts")

    def signature(self, prefix: str, now_ns: int) -> tuple[tuple[str, bool], ...]:
        return (
            (prefix + ":not_before", self.not_before_ns is None or now_ns >= self.not_before_ns),
            (prefix + ":not_after", self.expires_ns is None or now_ns <= self.expires_ns),
        )

    def accepts(self, now_ns: int) -> bool:
        return all(value for _, value in self.signature("", now_ns))


@dataclass(frozen=True)
class Forecast:
    """A supplied forecast, not an assurance of its empirical coverage.

    ``qualified`` is the historical mask.  Matching ``context`` and the time
    window determines the effective mask; a context mismatch does not erase the
    historical one.  A fresh qualification must have a fresh ``epoch``.
    """

    upper: Vector
    epoch: str
    qualified: bool
    context: str
    not_before_ns: int | None = None
    expires_ns: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.upper, (tuple, list)) or len(self.upper) != 4:
            raise ValueError("forecast must have four components")
        normalized = tuple(_fraction(item) for item in self.upper)
        if any(item < 0 for item in normalized):
            raise ValueError("forecast components must be nonnegative")
        object.__setattr__(self, "upper", normalized)
        if type(self.qualified) is not bool:
            raise TypeError("qualified must be a Boolean")
        if not isinstance(self.epoch, str) or not self.epoch:
            raise ValueError("forecast epoch is required")
        if not isinstance(self.context, str) or not self.context:
            raise ValueError("forecast context is required")
        TimeWindow(self.not_before_ns, self.expires_ns)

    @property
    def window(self) -> TimeWindow:
        return TimeWindow(self.not_before_ns, self.expires_ns)


@dataclass(frozen=True)
class BudgetWindow:
    window_id: str
    assigned: int
    minimum_success: Number
    errors: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.window_id, str) or not self.window_id:
            raise ValueError("window_id is required")
        _integer(self.assigned, "assigned", minimum=1)
        _integer(self.errors, "errors")
        if self.errors > self.assigned:
            raise ValueError("errors cannot exceed assigned operations")
        minimum_success = _fraction(self.minimum_success)
        if not 0 <= minimum_success <= 1:
            raise ValueError("minimum_success must be in [0,1]")
        object.__setattr__(self, "minimum_success", minimum_success)

    @property
    def allowed_errors(self) -> int:
        amount = self.assigned * (1 - self.minimum_success)
        return amount.numerator // amount.denominator

    @property
    def remaining(self) -> int:
        return self.allowed_errors - self.errors


@dataclass(frozen=True)
class ServiceLimits:
    latency_ms: Number
    cpu_percent: Number
    readiness_s: Number

    def __post_init__(self) -> None:
        for field in fields(self):
            value = _fraction(getattr(self, field.name))
            if value < 0:
                raise ValueError("service limits must be nonnegative")
            object.__setattr__(self, field.name, value)


@dataclass(frozen=True)
class Requirement:
    key: str
    expected: Any = True

    def __post_init__(self) -> None:
        if not isinstance(self.key, str) or not self.key or self.key.startswith("@"):
            raise ValueError("requirement must name a public fact")
        if self.expected is None:
            raise ValueError("unknown is not an affirmative required condition")
        object.__setattr__(self, "expected", _freeze(self.expected))


@dataclass(frozen=True)
class ActionSpec:
    name: str
    config_key: str
    increment: int = 1
    requirements: tuple[Requirement, ...] = ()
    phase_key: str = "phase_set"
    forecast_key: str = ""
    time_window: TimeWindow = TimeWindow()

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name or self.name == "a0":
            raise ValueError("an active action must have a name other than a0")
        if not isinstance(self.config_key, str) or not self.config_key or self.config_key.startswith("@"):
            raise ValueError("config_key must name a public configuration fact")
        _integer(self.increment, "increment", minimum=1)
        if not isinstance(self.phase_key, str) or not self.phase_key:
            raise ValueError("phase_key is required")
        object.__setattr__(self, "requirements", tuple(self.requirements))
        if any(not isinstance(item, Requirement) for item in self.requirements):
            raise TypeError("requirements must contain Requirement objects")
        if not self.forecast_key:
            object.__setattr__(self, "forecast_key", "forecast." + self.name)
        if not isinstance(self.time_window, TimeWindow):
            raise TypeError("time_window must be a TimeWindow")


class ReadView:
    """Immutable snapshot with tracked positive and negative reads.

    Missing keys return None (or an explicit default), and their tombstone
    version is tracked.  Creating a previously missing input invalidates the
    ticket just as changing an existing input does.
    """

    __slots__ = ("_values", "_versions", "_reads")

    def __init__(self, values: Mapping[str, Any], versions: Mapping[str, int]) -> None:
        self._values = MappingProxyType(dict(values))
        self._versions = MappingProxyType(dict(versions))
        self._reads: dict[str, int] = {}

    def get(self, key: str, default: Any = None) -> Any:
        if not isinstance(key, str):
            raise TypeError("fact name must be a string")
        self._reads[key] = self._versions.get(key, 0)
        return self._values.get(key, default)

    def read(self, key: str) -> Any:
        return self.get(key)

    @property
    def read_versions(self) -> tuple[tuple[str, int], ...]:
        return tuple(sorted(self._reads.items()))


@dataclass(frozen=True)
class SelectionInput:
    facts: ReadView
    forecasts: Mapping[str, tuple[Fraction, ...] | None]
    current: Mapping[str, bool]
    eligible: tuple[str, ...]
    limits: tuple[Fraction, ...]
    now_ns: int


@dataclass(frozen=True)
class Ticket:
    decision_id: str
    action: str
    prepared_ns: int
    deadline_ns: int
    read_versions: tuple[tuple[str, int], ...]
    time_signature: tuple[tuple[str, bool], ...]
    catalogue_digest: str
    selector_id: str
    selection_digest: str
    payload_digest: str

    def unsigned_payload(self) -> dict[str, Any]:
        return {field.name: getattr(self, field.name) for field in fields(self)
                if field.name != "payload_digest"}

    def digest_valid(self) -> bool:
        return self.payload_digest == _digest(self.unsigned_payload())


ReceiptStatus = Literal["applied_pending_observation", "confirmed", "failed", "unknown", "rejected"]


@dataclass(frozen=True)
class Receipt:
    decision_id: str
    payload_digest: str
    action: str
    status: ReceiptStatus
    reasons: tuple[str, ...]
    prepared_ns: int
    validated_ns: int | None = None
    committed_ns: int | None = None
    mutation_started_ns: int | None = None
    applied_ns: int | None = None
    observed_ns: int | None = None
    old_config: int | None = None
    new_config: int | None = None
    budget_before: int | None = None
    budget_after: int | None = None
    changed_versions: tuple[str, ...] = ()
    time_boundary_crossed_after_validation: bool = False
    idempotent_replay: bool = False
    control_only: bool = False


@dataclass(frozen=True)
class Prepared:
    decision_id: str
    status: Literal["prepared", "hold", "existing"]
    ticket: Ticket | None
    selected_action: str
    reason: str
    candidate_reasons: Mapping[str, tuple[str, ...]]
    baseline_status: str
    selector_result: Mapping[str, Any]
    receipt: Receipt | None = None


@dataclass
class _Evaluation:
    view: ReadView
    selection_input: SelectionInput
    time_signature: tuple[tuple[str, bool], ...]
    candidate_reasons: dict[str, tuple[str, ...]]
    baseline_status: str
    result: Mapping[str, Any]
    selected: str


Selector = Callable[[SelectionInput], Mapping[str, Any]]


class Coordinator:
    """Coordinate one local service scope, with no background autonomous loop.

    Public source facts use arbitrary non-@ keys.  Required common facts are
    ``context`` (nonempty string), ``model.digest`` (nonempty string), and
    ``intervention_basis`` (verified Boolean).  Each action additionally reads
    its phase set, configuration pointer, forecast and declared requirements.

    A phase set must be nonempty and contain only labels from ``phase_labels``;
    a set containing q0 is never accepted for an active protective action.

    ``commit`` increments the selected local configuration pointer under the
    same lock used for lifecycle updates.  The shared execution slot stays busy
    until an independent postcondition observation succeeds or a separately
    recorded recovery resolves a failed/unknown outcome.  Forecast U1 is never
    subtracted as if it were an observed failure.
    """

    def __init__(self, *, facts: Mapping[str, Any], actions: Sequence[ActionSpec],
                 selector: Selector, budget: BudgetWindow, limits: ServiceLimits,
                 selector_id: str, clock_ns: Callable[[], int] = time.monotonic_ns,
                 phase_labels: Sequence[str] = ("q0", "q1", "q2", "q3", "q4", "q5")) -> None:
        if not actions or any(not isinstance(action, ActionSpec) for action in actions):
            raise ValueError("at least one declared ActionSpec is required")
        if len({action.name for action in actions}) != len(actions):
            raise ValueError("duplicate action names")
        if not callable(selector) or not callable(clock_ns):
            raise TypeError("selector and clock_ns must be callable")
        if not isinstance(selector_id, str) or not selector_id:
            raise ValueError("selector_id must bind code and selection parameters")
        if not isinstance(budget, BudgetWindow) or not isinstance(limits, ServiceLimits):
            raise TypeError("typed budget and limits are required")
        if any(key.startswith("@") for key in facts):
            raise ValueError("@ fact names are reserved to the coordinator")
        self.lock = threading.RLock()
        self._facts = {key: _freeze(value) for key, value in facts.items()}
        self._versions = {key: 1 for key in facts}
        # Revocation belongs to the source key and epoch, not to the current
        # value.  Unknown/deleted facts must not erase a historical revocation.
        self._revoked_forecast_epochs: dict[str, set[str]] = {
            key: {value.epoch} for key, value in self._facts.items()
            if isinstance(value, Forecast) and not value.qualified
        }
        self._actions = tuple(actions)
        self._by_name = {action.name: action for action in self._actions}
        self._selector = selector
        self._selector_id = selector_id
        self._clock = clock_ns
        self._phase_labels = frozenset(phase_labels)
        if not self._phase_labels or any(not isinstance(x, str) or not x for x in self._phase_labels):
            raise ValueError("phase_labels must be nonempty strings")
        self._catalogue_digest = _digest({"actions": self._actions, "phase_labels": self._phase_labels})
        self._facts.update({"@budget": budget, "@limits": limits, "@busy": None,
                            "@catalogue": self._catalogue_digest, "@selector": selector_id})
        self._versions.update({key: 1 for key in ("@budget", "@limits", "@busy", "@catalogue", "@selector")})
        self._prepared: dict[str, Prepared] = {}
        self._issued: dict[str, Ticket] = {}
        self._receipts: dict[str, Receipt] = {}
        self._audit: list[Mapping[str, Any]] = []

    def _now(self) -> int:
        return _integer(self._clock(), "clock_ns")

    def _write(self, key: str, value: Any) -> None:
        self._facts[key] = _freeze(value)
        self._versions[key] = self._versions.get(key, 0) + 1
        if isinstance(value, Forecast) and not value.qualified:
            self._revoked_forecast_epochs.setdefault(key, set()).add(value.epoch)

    def _check_forecast_epoch(self, key: str, value: Any) -> None:
        if (isinstance(value, Forecast) and value.qualified
                and value.epoch in self._revoked_forecast_epochs.get(key, ())):
            raise ValueError("readmission requires a new forecast epoch")

    def _record(self, kind: str, **details: Any) -> None:
        self._audit.append(_freeze(_plain({"kind": kind, "at_ns": self._now(), **details})))

    def set_fact(self, key: str, value: Any) -> int:
        """An authoritative write; even a same-value write gets a new revision."""
        if not isinstance(key, str) or not key or key.startswith("@"):
            raise ValueError("public fact key is required")
        frozen = _freeze(value)
        with self.lock:
            self._check_forecast_epoch(key, frozen)
            self._write(key, frozen)
            self._record("fact_changed", key=key, revision=self._versions[key])
            return self._versions[key]

    def set_facts(self, changes: Mapping[str, Any]) -> None:
        """Validate the entire update before publishing it under the shared lock."""
        prepared = {key: _freeze(value) for key, value in changes.items()}
        if any(not isinstance(key, str) or not key or key.startswith("@") for key in prepared):
            raise ValueError("public fact keys are required")
        with self.lock:
            for key, value in prepared.items():
                self._check_forecast_epoch(key, value)
            for key, value in prepared.items():
                self._write(key, value)
            self._record("facts_changed", keys=tuple(sorted(prepared)))

    def remove_fact(self, key: str) -> None:
        if not isinstance(key, str) or not key or key.startswith("@"):
            raise ValueError("public fact key is required")
        with self.lock:
            self._facts.pop(key, None)
            self._versions[key] = self._versions.get(key, 0) + 1
            self._record("fact_removed", key=key, revision=self._versions[key])

    def complete_task(self, key: str) -> int:
        """Close exactly the caller-named task-generation fact, under the lock."""
        return self.set_fact(key, False)

    def consume_errors(self, count: int = 1) -> BudgetWindow:
        _integer(count, "count", minimum=1)
        with self.lock:
            old: BudgetWindow = self._facts["@budget"]
            new = replace(old, errors=old.errors + count)
            self._write("@budget", new)
            self._record("observed_errors", count=count, window_id=new.window_id,
                         observed_total=new.errors, remaining=new.remaining)
            return new

    def read_fact(self, key: str, default: Any = None) -> Any:
        """Read an immutable fact.  The server may hold .lock across several reads."""
        with self.lock:
            return self._facts.get(key, default)

    def snapshot(self) -> Mapping[str, Any]:
        with self.lock:
            return MappingProxyType(dict(self._facts))

    def fact_versions(self) -> Mapping[str, int]:
        with self.lock:
            return MappingProxyType(dict(self._versions))

    def audit_log(self) -> tuple[Mapping[str, Any], ...]:
        with self.lock:
            return tuple(self._audit)

    def _evaluate(self, now_ns: int, *, invoke_selector: bool = True) -> _Evaluation:
        # Caller holds the lock.  Snapshot prevents in-place callback mutation.
        view = ReadView(self._facts, self._versions)
        budget: BudgetWindow = view.read("@budget")
        limits: ServiceLimits = view.read("@limits")
        busy = view.read("@busy")
        view.read("@catalogue")
        view.read("@selector")
        context = view.read("context")
        model = view.read("model.digest")
        basis = view.read("intervention_basis")
        upper_limits = (Fraction(budget.remaining), limits.latency_ms,
                        limits.cpu_percent, limits.readiness_s)
        windows: list[tuple[str, bool]] = []
        forecasts: dict[str, tuple[Fraction, ...] | None] = {}
        current: dict[str, bool] = {}
        candidate_reasons: dict[str, tuple[str, ...]] = {}

        def forecast(action_name: str, key: str) -> tuple[bool, tuple[str, ...]]:
            value = view.read(key)
            if not isinstance(value, Forecast):
                forecasts[action_name] = None
                return False, ("forecast_unknown",)
            forecasts[action_name] = value.upper
            checks = value.window.signature("forecast:" + action_name, now_ns)
            windows.extend(checks)
            reasons = []
            if not value.qualified:
                reasons.append("forecast_revoked")
            if not isinstance(context, str) or not context or value.context != context:
                reasons.append("forecast_context_mismatch")
            if not all(ok for _, ok in checks):
                reasons.append("forecast_time_invalid")
            if action_name == "a0" and value.upper[3] != 0:
                reasons.append("invalid_baseline_readiness")
            return not reasons, tuple(reasons)

        baseline_current, baseline_reasons = forecast("a0", "forecast.a0")
        current["a0"] = baseline_current
        if not baseline_current:
            baseline_status = "unknown"
        else:
            baseline_status = ("violation" if any(a > b for a, b in zip(forecasts["a0"], upper_limits))
                               else "within_forecast_limits")
        candidate_reasons["a0"] = baseline_reasons
        eligible = []
        for spec in self._actions:
            forecast_ok, forecast_reasons = forecast(spec.name, spec.forecast_key)
            reasons = list(forecast_reasons)
            action_windows = spec.time_window.signature("action:" + spec.name, now_ns)
            windows.extend(action_windows)
            if not all(ok for _, ok in action_windows):
                reasons.append("action_time_invalid")
            for requirement in spec.requirements:
                if not _strict_equal(view.read(requirement.key), requirement.expected):
                    reasons.append("requirement:" + requirement.key)
            phase_set = view.read(spec.phase_key)
            if (not isinstance(phase_set, (tuple, frozenset)) or not phase_set
                    or any(not isinstance(label, str) or label not in self._phase_labels for label in phase_set)):
                reasons.append("phase_unknown")
            elif "q0" in phase_set:
                reasons.append("benign_phase_possible")
            config = view.read(spec.config_key)
            if type(config) is not int or config < 0:
                reasons.append("configuration_unknown")
            if type(basis) is not bool or not basis:
                reasons.append("no_independent_basis")
            if not isinstance(model, str) or not model:
                reasons.append("model_identity_unknown")
            if not baseline_current:
                reasons.append("baseline_not_current")
            if busy is not None:
                reasons.append("execution_scope_busy")
            current[spec.name] = forecast_ok and not reasons
            numeric_ok = (forecasts[spec.name] is not None
                          and all(a <= b for a, b in zip(forecasts[spec.name], upper_limits)))
            if not numeric_ok:
                reasons.append("forecast_limits_exceeded")
            if current[spec.name] and numeric_ok:
                eligible.append(spec.name)
            candidate_reasons[spec.name] = tuple(reasons)

        selection_input = SelectionInput(
            view, MappingProxyType(forecasts), MappingProxyType(current),
            tuple(eligible), tuple(upper_limits), now_ns)
        result: Mapping[str, Any] = {"action": "a0", "reason": "not_evaluated"}
        if invoke_selector:
            try:
                supplied = self._selector(selection_input)
                if not isinstance(supplied, Mapping):
                    raise TypeError("selector must return a mapping")
                result = _freeze(dict(supplied))
            except Exception as error:
                result = _freeze({"action": "a0", "reason": "selector_error",
                                  "error_type": type(error).__name__, "error": str(error)})
        selected = result.get("action", "a0")
        if selected != "a0" and selected not in eligible:
            result = _freeze({"action": "a0", "reason": "selector_returned_inadmissible_action",
                              "original_action": str(selected)})
            selected = "a0"
        return _Evaluation(view, selection_input, tuple(sorted(windows)),
                           candidate_reasons, baseline_status, result, selected)

    def prepare(self, decision_id: str, *, ttl_ns: int = 1_000_000_000) -> Prepared:
        if not isinstance(decision_id, str) or not decision_id:
            raise ValueError("decision_id is required")
        _integer(ttl_ns, "ttl_ns", minimum=1)
        with self.lock:
            if decision_id in self._prepared:
                previous = self._prepared[decision_id]
                return replace(previous, status="existing", receipt=self._receipts.get(decision_id))
            now = self._now()
            evaluation = self._evaluate(now)
            selected = evaluation.selected
            reason = str(evaluation.result.get("reason", "unspecified"))
            if selected == "a0":
                result = Prepared(decision_id, "hold", None, "a0", reason,
                                  MappingProxyType(evaluation.candidate_reasons),
                                  evaluation.baseline_status, evaluation.result)
                self._prepared[decision_id] = result
                self._record("held", decision_id=decision_id, reason=reason,
                             candidate_reasons=evaluation.candidate_reasons)
                return result
            payload = dict(decision_id=decision_id, action=selected, prepared_ns=now,
                           deadline_ns=now + ttl_ns,
                           read_versions=evaluation.view.read_versions,
                           time_signature=evaluation.time_signature,
                           catalogue_digest=self._catalogue_digest,
                           selector_id=self._selector_id,
                           selection_digest=_digest(evaluation.result))
            ticket = Ticket(**payload, payload_digest=_digest(payload))
            self._issued[decision_id] = ticket
            result = Prepared(decision_id, "prepared", ticket, selected, reason,
                              MappingProxyType(evaluation.candidate_reasons),
                              evaluation.baseline_status, evaluation.result)
            self._prepared[decision_id] = result
            self._record("prepared", ticket=ticket)
            return result

    def _rejected(self, ticket: Ticket, reasons: tuple[str, ...], now: int,
                  *, changed: tuple[str, ...] = (), persist: bool = True,
                  control_only: bool = False) -> Receipt:
        receipt = Receipt(ticket.decision_id, ticket.payload_digest, ticket.action,
                          "rejected", reasons, ticket.prepared_ns, validated_ns=now,
                          changed_versions=changed, control_only=control_only)
        if persist:
            self._receipts[ticket.decision_id] = receipt
        self._record("rejected", receipt=receipt)
        return receipt

    def commit(self, ticket: Ticket) -> Receipt:
        """Revalidate and increment the local pointer under the common lock."""
        return self._commit(ticket, control_only=False)

    def _legacy_commit_for_control(self, ticket: Ticket) -> Receipt:
        """Controlled mechanism comparison only; never the production path.

        Uses the SAME prepared decision, identity check, catalogue and one-scope
        slot, but omits final dependency/time/semantic/forecast/budget validation.
        It only increments the finite catalogue's local in-memory pointer.
        """
        return self._commit(ticket, control_only=True)

    def _commit(self, ticket: Ticket, *, control_only: bool) -> Receipt:
        if not isinstance(ticket, Ticket):
            raise TypeError("an issued immutable Ticket is required")
        with self.lock:
            now = self._now()
            if not ticket.digest_valid():
                return self._rejected(ticket, ("ticket_digest_invalid",), now, persist=False,
                                      control_only=control_only)
            existing = self._receipts.get(ticket.decision_id)
            if existing is not None:
                if existing.payload_digest != ticket.payload_digest:
                    return self._rejected(ticket, ("decision_id_payload_conflict",), now,
                                          persist=False, control_only=control_only)
                return replace(existing, idempotent_replay=True)
            issued = self._issued.get(ticket.decision_id)
            if issued is None or issued.payload_digest != ticket.payload_digest:
                return self._rejected(ticket, ("ticket_not_issued_or_payload_conflict",), now,
                                      persist=False, control_only=control_only)
            if ticket.catalogue_digest != self._catalogue_digest or ticket.selector_id != self._selector_id:
                return self._rejected(ticket, ("implementation_identity_changed",), now,
                                      control_only=control_only)
            # A common execution slot is retained in BOTH experimental variants.
            if self._facts["@busy"] is not None:
                return self._rejected(ticket, ("execution_scope_busy",), now,
                                      control_only=control_only)
            changed: tuple[str, ...] = ()
            if not control_only:
                reasons = []
                changed = tuple(key for key, version in ticket.read_versions
                                if self._versions.get(key, 0) != version)
                if changed:
                    reasons.append("read_versions_changed")
                if now < ticket.prepared_ns:
                    reasons.append("clock_reversed")
                if now > ticket.deadline_ns:
                    reasons.append("ticket_expired")
                evaluation = self._evaluate(now)
                if evaluation.time_signature != ticket.time_signature:
                    reasons.append("time_conditions_changed")
                if evaluation.selected != ticket.action:
                    reasons.append("selection_or_conditions_changed")
                if ticket.action not in evaluation.selection_input.eligible:
                    reasons.append("selected_action_not_currently_admissible")
                # If a supposedly pure selector starts reading a different input,
                # accepting the old read set would silently weaken its contract.
                old_keys = {key for key, _ in ticket.read_versions}
                if {key for key, _ in evaluation.view.read_versions} != old_keys:
                    reasons.append("selection_read_set_changed")
                if reasons:
                    return self._rejected(ticket, tuple(dict.fromkeys(reasons)), now,
                                          changed=changed)
                # The selector may take time even though source writers are
                # locked out. Repeat every explicit time predicate immediately
                # before the logical local application point.
                final_now = self._now()
                final_time = self._evaluate(final_now, invoke_selector=False).time_signature
                if final_now < now or final_now > ticket.deadline_ns or final_time != ticket.time_signature:
                    return self._rejected(ticket, ("time_conditions_changed_during_validation",),
                                          final_now)
                now = final_now
            spec = self._by_name[ticket.action]
            old_config = self._facts.get(spec.config_key)
            if type(old_config) is not int or old_config < 0:
                return self._rejected(ticket, ("configuration_not_executable",), now,
                                      control_only=control_only)
            before: BudgetWindow = self._facts["@budget"]
            # Diagnostic only in the control variant: it does not affect that
            # variant's decision. Compare with validation time, not preparation.
            validation_time_signature = self._evaluate(now, invoke_selector=False).time_signature
            # Linearization for registered LOCAL facts: lifecycle/config writers
            # share this lock.  Wall-clock checks apply to sampled 'now'; no
            # claim is made about a later remote command or future SLO outcomes.
            self._write("@busy", ticket.decision_id)
            mutation_started_ns = self._now()
            new_config = old_config + spec.increment
            self._write(spec.config_key, new_config)
            applied_ns = self._now()
            applied_time_signature = self._evaluate(applied_ns, invoke_selector=False).time_signature
            time_boundary_crossed = ((now <= ticket.deadline_ns < applied_ns)
                                     or applied_time_signature != validation_time_signature)
            receipt = Receipt(ticket.decision_id, ticket.payload_digest, ticket.action,
                              "applied_pending_observation", (), ticket.prepared_ns,
                              validated_ns=now, committed_ns=now,
                              mutation_started_ns=mutation_started_ns, applied_ns=applied_ns,
                              old_config=old_config, new_config=new_config,
                              budget_before=before.remaining, budget_after=before.remaining,
                              time_boundary_crossed_after_validation=time_boundary_crossed,
                              control_only=control_only)
            self._receipts[ticket.decision_id] = receipt
            self._record("local_pointer_applied", receipt=receipt)
            return receipt

    def observe_postcondition(self, decision_id: str, success: bool | None,
                              *, evidence: Mapping[str, Any] | None = None) -> Receipt:
        """Record an independent observation; an internal return is insufficient.

        None means UNKNOWN and False means FAILED. Both retain the execution slot
        pending explicit reconciliation.  This call records the caller's evidence
        and does not authenticate it or claim production-grade source attestation.
        """
        if success is not None and type(success) is not bool:
            raise TypeError("postcondition success is Boolean or unknown")
        if evidence is None or not isinstance(evidence, Mapping) or not evidence:
            raise ValueError("an explicit observation record is required")
        preserved_evidence = _freeze(evidence)
        with self.lock:
            receipt = self._receipts.get(decision_id)
            if receipt is None or receipt.status == "rejected":
                raise ValueError("no local application to observe")
            if receipt.status == "confirmed":
                return replace(receipt, idempotent_replay=True)
            if self._facts["@busy"] != decision_id:
                raise RuntimeError("execution slot does not belong to this decision")
            status: ReceiptStatus = "unknown" if success is None else ("confirmed" if success else "failed")
            updated = replace(receipt, status=status, observed_ns=self._now())
            self._receipts[decision_id] = updated
            self._record("postcondition_observed", receipt=updated, evidence=preserved_evidence)
            if success is True:
                self._write("@busy", None)
            return updated

    def reconcile_scope(self, decision_id: str, *, evidence: Mapping[str, Any]) -> None:
        """Explicitly resolve a failed/unknown operation after service inspection.

        It does not roll back a mutation or refund observed errors. A subsequent
        action requires a NEW decision ID and a new preparation from current facts.
        """
        if not isinstance(evidence, Mapping) or not evidence:
            raise ValueError("explicit reconciliation evidence is required")
        preserved = _freeze(evidence)
        with self.lock:
            receipt = self._receipts.get(decision_id)
            if receipt is None or receipt.status not in ("failed", "unknown"):
                raise ValueError("reconciliation is only for failed or unknown operations")
            if self._facts["@busy"] != decision_id:
                raise RuntimeError("execution slot does not belong to this decision")
            self._write("@busy", None)
            self._record("scope_reconciled", decision_id=decision_id, evidence=preserved)

    def receipt(self, decision_id: str) -> Receipt | None:
        with self.lock:
            return self._receipts.get(decision_id)
