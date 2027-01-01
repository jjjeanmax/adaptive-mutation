"""Pure, deterministic selector for article 4 v0.6 (no network or execution).

Metric order is (new failed operations, successful-operation p95 in milliseconds,
sampled peak CPU percent, time to readiness in seconds).  ``forecasts`` contains
upper forecasts fixed before selection, not the outcomes of the selected run.
``current`` is the caller's validity decision for the same configuration, load
regime and observation window.  This module does not establish forecast coverage.

Example::

    result = select_action(
        {"a0": (0, 95, 50, 0), "aE": (0, 110, 62, 4),
         "aS": (1, 125, 70, 8)},
        (0, 110, 65, 4),
        FAMILIES["S_more"],
    )
    assert result["action"] == "aE"

All comparisons use Fraction arithmetic. Floating-point inputs are interpreted
as their decimal string values, with no rounding to a display precision.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
import math
from typing import TypeAlias

Number: TypeAlias = int | float | Decimal | Fraction | str
Vector: TypeAlias = Sequence[Number]

DEFAULT_SCALES = (1, 20, 10, 4)
DEFAULT_MUTATIONS = {"aE": frozenset({"E"}), "aS": frozenset({"S"})}
DEFAULT_ORDER = ("aE", "aS")
FAMILIES = {
    "E_more": (("E", "E", "ES", "S"), ("E", "ES")),
    "S_more": (("S", "S", "ES", "E"), ("S", "ES")),
    "equal": (("E", "S"), ("E", "S")),
    "unaffected": (("X", "X"), ("X",)),
}


@dataclass(frozen=True)
class Continuation:
    """One continuation; repeated records are distinct weighted continuations.

    ``requires`` names previous versions whose validity is needed, not every
    field of a request. For example, frozenset({"S"}) permits an independently
    refreshed address while the previous descriptor is reused.
    """

    requires: frozenset[str]
    weight: Number = 1


class _InputError(ValueError):
    pass


def _number(value: Number, label: str) -> Fraction:
    if isinstance(value, bool) or not isinstance(
        value, (int, float, Decimal, Fraction, str)
    ):
        raise _InputError(f"{label}: expected a finite number")
    try:
        result = value if isinstance(value, Fraction) else Fraction(str(value))
        if not math.isfinite(float(result)):
            raise ValueError("non-finite")
    except (ValueError, TypeError, ZeroDivisionError, OverflowError) as error:
        raise _InputError(f"{label}: expected a finite number") from error
    return result


def _vector(values: Vector, label: str) -> tuple[Fraction, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
        raise _InputError(f"{label}: expected a four-component sequence")
    if len(values) != 4:
        raise _InputError(f"{label}: expected exactly four components")
    return tuple(_number(value, f"{label}[{j}]") for j, value in enumerate(values))


def _versions(values: Iterable[str], label: str) -> frozenset[str]:
    if isinstance(values, (str, bytes)):
        raise _InputError(f"{label}: supply a collection of version names")
    try:
        result = frozenset(values)
    except TypeError as error:
        raise _InputError(f"{label}: invalid version collection") from error
    if any(not isinstance(item, str) or not item for item in result):
        raise _InputError(f"{label}: version names must be nonempty strings")
    return result


def _hypotheses(values: Sequence[Sequence[Continuation | str | Iterable[str]]]):
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence) or not values:
        raise _InputError("hypotheses: expected a nonempty sequence")
    normalized = []
    for hi, hypothesis in enumerate(values):
        if isinstance(hypothesis, (str, bytes)) or not isinstance(hypothesis, Sequence) or not hypothesis:
            raise _InputError(f"hypotheses[{hi}]: expected a nonempty sequence")
        paths = []
        for pi, continuation in enumerate(hypothesis):
            label = f"hypotheses[{hi}][{pi}]"
            if isinstance(continuation, Continuation):
                required = _versions(continuation.requires, label + ".requires")
                weight = _number(continuation.weight, label + ".weight")
            elif isinstance(continuation, str):
                # The article's compact notation only: ES means {E, S}.
                if continuation not in ("E", "S", "ES", "X"):
                    raise _InputError(f"{label}: use Continuation for explicit version names")
                required, weight = frozenset(continuation), Fraction(1)
            else:
                required, weight = _versions(continuation, label), Fraction(1)
            if weight <= 0:
                raise _InputError(f"{label}.weight: must be positive")
            paths.append((required, weight))
        normalized.append(tuple(paths))
    return tuple(normalized)


def _json_vector(values: tuple[Fraction, ...] | None):
    if values is None:
        return None
    return [int(value) if value.denominator == 1 else float(value) for value in values]


def select_action(
    forecasts: Mapping[str, Vector | None],
    limits: Vector,
    hypotheses: Sequence[Sequence[Continuation | str | Iterable[str]]],
    *,
    basis: bool = True,
    current: Mapping[str, bool] | None = None,
    scales: Vector = DEFAULT_SCALES,
    numeric_checks: bool = True,
    action_order: Sequence[str] = DEFAULT_ORDER,
    mutations: Mapping[str, Iterable[str]] | None = None,
) -> dict:
    """Return a JSON-serializable decision, with no side effects.

    ``current`` may override the validity of individual actions. Without an
    override, an available forecast is treated as current. A missing forecast
    is unavailable; explicitly marking a missing forecast current is invalid.
    Stale forecasts are not inspected or used. ``a0`` recovery must be zero:
    retaining a configuration does not initiate a new switch.

    ``numeric_checks=False`` is the article's component-control variant: only
    the four numeric admission checks are disabled. The baseline status still
    records comparison with the actual limits. A baseline forecast violation
    never acts as a gate; an admissible active action may improve that baseline.

    ``G`` and ``C`` use rational strings or null. Diagnostics follow the gates:
    G is evaluated for feasible candidates; C for those with positive G.
    Their null values mean not evaluated, never zero risk or zero effect.
    """
    result = {
        "action": "a0", "reason": "invalid_input", "baseline": "unknown",
        "feasible": [], "positive": [], "front": [], "G": {}, "C": {},
        "selected_forecast": None, "selected_forecast_exact": None,
        "active_violation": False, "input_errors": [],
        "numeric_checks": numeric_checks if isinstance(numeric_checks, bool) else None,
    }
    try:
        if not isinstance(basis, bool) or not isinstance(numeric_checks, bool):
            raise _InputError("basis and numeric_checks must be bool")
        if not isinstance(forecasts, Mapping):
            raise _InputError("forecasts: expected a mapping")
        if current is not None and not isinstance(current, Mapping):
            raise _InputError("current: expected a mapping")
        b, s = _vector(limits, "limits"), _vector(scales, "scales")
        if b[0].denominator != 1:
            raise _InputError("limits[0]: remaining error budget must be an integer")
        if any(value < 0 for value in b[1:]):
            raise _InputError("latency, CPU and recovery limits must be nonnegative")
        if any(value <= 0 for value in s):
            raise _InputError("all scales must be positive")
        H = _hypotheses(hypotheses)
        M_input = DEFAULT_MUTATIONS if mutations is None else mutations
        if not isinstance(M_input, Mapping) or not M_input:
            raise _InputError("mutations: expected a nonempty active catalogue")
        if any(not isinstance(a, str) or not a or a == "a0" for a in M_input):
            raise _InputError("mutations: active action names must be nonempty and different from a0")
        M = {a: _versions(v, f"mutations[{a}]") for a, v in M_input.items()}
        if isinstance(action_order, (str, bytes)) or not isinstance(action_order, Sequence):
            raise _InputError("action_order: expected a complete ordered sequence")
        if len(action_order) != len(M) or set(action_order) != set(M):
            raise _InputError("action_order must contain each active action exactly once")
        actions = tuple(action_order)
        rank = {a: i for i, a in enumerate(actions)}
        if current is not None and set(current) - {"a0", *actions}:
            raise _InputError("current contains an unknown action")
        U, V = {}, {}
        for a in ("a0", *actions):
            supplied = forecasts.get(a) is not None
            flag = supplied if current is None else current.get(a, supplied)
            if not isinstance(flag, bool):
                raise _InputError(f"current[{a}]: expected bool")
            V[a] = flag
            U[a] = None
            if flag:
                if not supplied:
                    raise _InputError(f"forecasts[{a}]: missing forecast marked current")
                U[a] = _vector(forecasts[a], f"forecasts[{a}]")
                if any(value < 0 for value in U[a]):
                    raise _InputError(f"forecasts[{a}]: components must be nonnegative")
        if V["a0"] and U["a0"][3] != 0:
            raise _InputError("forecasts[a0][3]: no new switch means zero recovery component")
    except (ValueError, TypeError) as error:
        result["input_errors"] = [str(error)]
        return result

    result["G"] = {a: None for a in actions}
    result["C"] = {a: None for a in actions}
    if V["a0"]:
        result["baseline"] = (
            "violation" if any(u > limit for u, limit in zip(U["a0"], b))
            else "within_forecast_limits"
        )
        result["selected_forecast"] = _json_vector(U["a0"])
        result["selected_forecast_exact"] = [str(u) for u in U["a0"]]
    if not basis:
        result["reason"] = "no_basis"
        return result
    if not V["a0"]:
        result["reason"] = "baseline_missing"
        return result

    F = tuple(a for a in actions if V[a] and (
        not numeric_checks or all(u <= limit for u, limit in zip(U[a], b))
    ))
    result["feasible"] = list(F)
    if not F:
        result["reason"] = "no_feasible"
        return result

    G = {
        a: min(
            sum(w for dependencies, w in hypothesis if dependencies & M[a])
            / sum(w for _, w in hypothesis)
            for hypothesis in H
        )
        for a in F
    }
    result["G"].update({a: str(G[a]) for a in F})
    positive = tuple(a for a in F if G[a] > 0)
    result["positive"] = list(positive)
    if not positive:
        result["reason"] = "no_positive_coverage"
        return result

    C = {
        a: max(max(Fraction(0), U[a][j] - U["a0"][j]) / s[j] for j in range(4))
        for a in positive
    }
    result["C"].update({a: str(C[a]) for a in positive})

    def dominates(a, other):
        return (
            G[a] >= G[other]
            and all(u <= v for u, v in zip(U[a], U[other]))
            and (G[a] > G[other] or any(u < v for u, v in zip(U[a], U[other])))
        )

    front = tuple(a for a in positive if not any(
        other != a and dominates(other, a) for other in positive
    ))
    selected = min(front, key=lambda a: (-G[a], C[a], rank[a]))
    result.update(
        action=selected, reason="selected", front=list(front),
        selected_forecast=_json_vector(U[selected]),
        selected_forecast_exact=[str(u) for u in U[selected]],
        active_violation=any(u > limit for u, limit in zip(U[selected], b)),
    )
    return result
