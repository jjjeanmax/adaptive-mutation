"""Threshold sensitivity for the grouped, published durations in EXTERNAL295.md."""
import json


# (duration in seconds, stated unit in seconds, independently judged improper)
OBSERVATIONS = (
    (25, 1, False), (14 * 60, 60, False),                   # PHIPA 44, §§62, 72
    (8 * 60, 60, True), (12 * 60, 60, True), (15 * 60, 60, True),  # PHIPA 109, §32
)


def minimum_errors(points, longer):
    """Flag duration >= threshold, or <= for the reverse direction."""
    # Reversing the axis keeps the same inclusive comparison, including ties.
    scores = [(d if longer else -d, bad) for d, bad in points]
    cuts = {score for score, _ in scores}
    cuts.add(max(cuts) + 1)  # Also allow flagging nobody.
    return min(sum((score >= cut) != bad for score, bad in scores) for cut in cuts)


def error_range(units, longer):
    """Sharp limits on the minimum error count over independent closed intervals."""
    def endpoint_errors(favourable):
        points = []
        for duration, unit, bad in OBSERVATIONS:
            # One simultaneous endpoint assignment helps every possible cut.
            higher_helps = bad if longer else not bad
            sign = 1 if higher_helps == favourable else -1
            points.append((duration + sign * unit * units, bad))
        return minimum_errors(points, longer)

    return [endpoint_errors(True), endpoint_errors(False)]


def summary():
    return {name: {"at_least": error_range(units, True),
                   "at_most": error_range(units, False)}
            for name, units in (("nominal", 0), ("half_unit", 0.5), ("full_unit", 1))}


if __name__ == "__main__":
    print(json.dumps(summary(), indent=2))
