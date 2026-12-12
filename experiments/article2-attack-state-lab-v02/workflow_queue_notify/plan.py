"""Published ordinary work schedule in milliseconds, independent from telemetry."""
GROUPS = 12
PERIOD = 15_000_000
HORIZON = 130 * PERIOD
MS = 1_000_000
MODES = ("poll", "notify")
CODES = ("A", "B")
FIELDS = ("a", "b", "a_depth", "b_depth")


def plan(group, actor):
    kind = (group + actor) % 4
    active = (("A",), ("B",), CODES, ())[kind]
    jobs = []
    for ci, code in enumerate(CODES):
        for ordinal, (offset, duration) in enumerate(((77, 42), (265, 108), (550, 57),
                                                    (830, 132), (1230, 66), (1480, 68), (1720, 71))):
            jitter = (7 * group + 11 * actor + ordinal * 4 + ci * 5) % 15
            start = offset + jitter + ci * 17
            if code in active:
                jobs.append((start, code, (9, duration // 2, duration)))
            else:
                jobs.append((start, code, (9, duration // 2)))
                jobs.append((start + 18, code, (duration // 2,)))
        # Hard negative: a two-page job and an independent one-page job on every SID.
        jobs.extend(((1020 + ci * 20, code, (18, 68)), (1042 + ci * 20, code, (52,))))
    return sorted(jobs)


def phase(ns):
    return "ordinary" if ns <= 1440*MS else "silence" if ns <= 1620*MS else "restored"
