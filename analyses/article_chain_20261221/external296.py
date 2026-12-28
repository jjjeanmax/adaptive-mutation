"""Reproduce the constant-shift bound in EXTERNAL296.md from published extrema."""
import json


def check():
    # Hundredths of a percentage point, exact integer arithmetic.
    low, high = 1020, 3740
    centre, radius = (low + high) // 2, (high - low) // 2
    # A shift outside [low, high] has larger worst error than either endpoint.
    best = min((max(abs(low - c), abs(high - c)), c) for c in range(low, high + 1))
    if best != (radius, centre):
        raise ArithmeticError("Enumeration disagrees with midpoint calculation")
    # Sensitivity only, assuming nearest 0.1 percentage point; ±0.05 per end.
    radii = [(b - a) / 200 for a in (low - 5, low + 5)
             for b in (high - 5, high + 5)]
    return {"constant_shift_pp": centre / 100, "minimax_error_pp": radius / 100,
            "rounding_bounds_for_minimax_error_pp": [min(radii), max(radii)]}


if __name__ == "__main__":
    print(json.dumps(check(), indent=2))
