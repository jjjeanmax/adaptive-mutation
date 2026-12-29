"""Reproduce bounds from aggregate figures only, OIPC Saskatchewan, EXTERNAL323.md."""

from datetime import date
from math import ceil


def bounds(events, slots):
    """Lower bounds for discarded rows, ambiguous rows and largest group."""
    if events < 1 or slots < 1:
        raise ValueError("Positive counts required")
    lost = max(0, events - slots)
    ambiguous = lost + 1 if lost else 0
    return lost, ambiguous, ceil(events / slots)


def main():
    # OIPC 108-2024, pp. 2 and 7. Minute labels, not elapsed task time.
    minutes = [(28, 7*60+56, 16*60+51), (5, 9*60+50, 9*60+50),
               (4, 16*60+38, 16*60+39)]
    results = [bounds(count, last - first + 1) for count, first, last in minutes]
    lost = sum(row[0] for row in results)
    ambiguous = sum(row[1] for row in results)
    count = sum(row[0] for row in minutes)
    print("108-2024 per day (lost, ambiguous, max group lower bound)", results)
    print("events, max unique keys, min ambiguous", count, count-lost, ambiguous)
    print("calendar days to letter", (date(2022, 11, 29) - date(2022, 8, 10)).days)

    # OIPC 168-2024, 177--179-2024, p. 9. Separate case and denominator.
    first, second, union, incidents = 16, 108, 114, 371
    shared = first + second - union
    print("eHR only, both, PIP only", first-shared, shared, second-shared)
    print("person key", bounds(incidents, union))
    print("person and system key", bounds(incidents, first + second))
    assert (count, lost, ambiguous) == (37, 6, 8)
    assert shared == 10 and bounds(incidents, first + second)[0] == 247


if __name__ == "__main__":
    main()
