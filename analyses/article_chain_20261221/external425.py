"""Recalculate bounds from published aggregate statements. No event traces or network input."""
import json


# Exaforce, 26 Dec 2026. Timeline (UTC), Stage 6, How far it got and Pattern 2.
# The two lower bounds are unordered. The publication gives no per-hour sequence.
SOURCE = "https://www.exaforce.com/threat-intelligence/ai-agent-sandbox-imds-credential-theft-entra"
FIRST, EXAMPLE, LAST = "03:10:46", "04:00:05", "04:21:10"
READS = 3211
HOUR_MINIMA = (201, 1001)  # strictly more than 200 and 1000
THRESHOLD = 50
DEADLINE = 250  # Lab02 ms, tested only against a hypothetical proxy


def millis(clock):
    h, m, s = map(int, clock.split(":"))
    return 1000 * (3600 * h + 60 * m + s)


def calculate():
    a, e, b = map(millis, (FIRST, EXAMPLE, LAST))
    hour = 3600_000
    floor = (a // hour) * hour
    cutoff = floor + hour
    stop = cutoff + hour
    if not (floor < a < cutoff <= e <= b < stop):
        raise ValueError("Check UTC buckets")
    # Conditional on the two reported groups lying in those two UTC hours.
    # No assumption of continuous activity follows from the first/last timestamps.
    report = {
        "source": SOURCE,
        "calendar_read_envelope_s": (b - a) // 1000,
        "early_if_first_hour_start_used_s": (a - floor) // 1000,
        "late_if_second_hour_end_used_s": (stop - b) // 1000,
        "outside_envelope_s": ((a - floor) + (stop - b)) // 1000,
        "start_to_first_hour_close_s": (cutoff - a) // 1000,
        "first_hour_close_to_example_s": (e - cutoff) // 1000,
        "first_hour_close_to_last_s": (b - cutoff) // 1000,
        "extra_delay_sensitivity": [],
    }
    # Simple fixed publication-delay scenario for a completed hourly result.
    # Not estimates of the actual Graph, investigator or defender latency.
    for delay_s in (0, 60, 1269, 1270, 1800, 7200):
        issued = cutoff + delay_s * 1000
        report["extra_delay_sensitivity"].append({
            "extra_delay_s": delay_s,
            "margin_before_example_s": (e - issued) // 1000,
            "margin_before_last_s": (b - issued) // 1000,
            "strictly_before_last": issued < b,
            "within_250_ms_of_first_read": issued - a < DEADLINE,
        })

    # A feasibility argument about aggregates only. There are no synthetic traces.
    # Put 49 different mailbox identifiers before a cut, then add a 50th
    # somewhere in the first hour. Leave room for all remaining distinct IDs.
    # Repeated reads can absorb the surplus regardless of which hour is larger.
    if min(HOUR_MINIMA) < THRESHOLD or sum(HOUR_MINIMA) > READS or THRESHOLD < 2:
        raise ValueError("The chosen existence argument no longer applies")
    report["conditional_aggregate_counterexamples"] = []
    for n1, n2 in (HOUR_MINIMA, HOUR_MINIMA[::-1]):
        # Candidate counts with both totals fixed and the second hour containing
        # at least two recorded reads (the example and the last read).
        for at_ms in (100, cutoff - a - 1000):
            before, after = THRESHOLD - 1, n1 - THRESHOLD
            if not (0 < at_ms < cutoff - a and before >= 1 and after >= 0
                    and n2 >= 2 and READS - n1 - n2 >= 0):
                raise ValueError("Infeasible aggregate witness")
            report["conditional_aggregate_counterexamples"].append({
                "hypothetical_first_hour_distinct": n1,
                "hypothetical_second_hour_distinct": n2,
                "hypothetical_repeat_reads": READS - n1 - n2,
                "hypothetical_50th_distinct_offset_ms": at_ms,
                "crosses_before_proxy_deadline_ignoring_all_delays": at_ms < DEADLINE,
            })
    return report


if __name__ == "__main__":
    print(json.dumps(calculate(), indent=2, sort_keys=True))
