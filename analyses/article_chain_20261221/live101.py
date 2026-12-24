"""Passive two-policy monitor. Every tick starts a query for one of four offsets."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import live96
import measure98 as models
from phase_replay.blind_windows import pack, parse, key, require
from phase_volume import classify
from phase_schedule import Schedule, STEP, DUE, MODES, UNKNOWN


class Stream:
    def __init__(self):
        self.features, self.models, self.onset = models.setup()
        self.policies = {m: Schedule(m) for m in MODES}
        self.last = {}

    def update(self, row):
        ids = live96.validate(row)
        tick, final = row['tick'], row['final']
        require(self.last.get(ids, 3) == tick - 1)
        t = tick * .05
        status, y, z, onset, parts = self.features.cut(
            ids, t, live96.aligned(row['events']), row['sources'])
        result = classify(self.models, status, y, z, parts, t, constant=True)
        current = models.code(result.possible)
        second = models.code(self.onset.score(onset)[0])
        confidence = round(result.probabilities[4] * 1_000_000) if result.probabilities else 0
        out = {m: policy.update(ids, tick, current, second, confidence,
                                available=all(row['sources'].values()), final=final)
               for m, policy in self.policies.items()}
        self.last[ids] = -1 if final else tick
        if final:
            self.features.close(ids)
        return dict(session=ids[0], task=ids[1], tick=tick, final=final, current=current,
                    onset=second, confidence=confidence, source=status, responses=out)


class Consumer:
    """Check all pending request identities and deadlines, including time spent validating."""
    def __init__(self):
        self.tasks = {}

    def accept(self, msg, parsed, clock):
        ids = key(msg)
        last, prior_time, prior = self.tasks.get(ids, (3, 0, {m: set() for m in MODES}))
        t, final = msg['tick'], msg['final']
        require(type(t) is int and last >= 3 and t == last + 1 and type(final) is bool
                and type(parsed) is int and parsed >= max(t * STEP, prior_time)
                and type(msg['responses']) is dict and set(msg['responses']) == set(MODES))
        require(all(type(msg[k]) is int and msg[k] in range(7) for k in ('current', 'onset')))
        require(type(msg['confidence']) is int and 0 <= msg['confidence'] <= 1_000_000)
        source = msg['source']
        require(source in ('observed', 'empty_window', 'recovering', 'missing_source'))
        pending, answers = {}, {}
        for m in MODES:
            remain = prior[m] | {t}
            rows = msg['responses'][m]
            require(type(rows) is list)
            accepted = []
            for item in rows:
                require(isinstance(item, (list, tuple)) and len(item) == 3)
                start, q, reason = item
                require(type(start) is int and start in remain and 0 <= t - start <= 2
                        and type(q) is int and q in range(7))
                require((reason == 'missing_source') == (source == 'missing_source'))
                if q == UNKNOWN:
                    require(reason == 'missing_source' or reason == 'uncertain' and t > start
                            or reason == 'no_followup' and final)
                else:
                    require(source == reason == 'observed' and msg['current'] == q
                            and (t > start or msg['onset'] == q))
                remain.remove(start)
                accepted.append((start, q))
            require(not remain if final or source == 'missing_source'
                    else all(start > t - 2 for start in remain))
            pending[m], answers[m] = remain, accepted
        done = clock()
        require(type(done) is int and done >= parsed)
        self.tasks[ids] = (-1 if final else t, done, pending)
        usable = {m: [(s, UNKNOWN if final or done > s * STEP + DUE else v) for s,v in pairs]
                  for m,pairs in answers.items()}
        return done, usable


def run():
    stream = Stream()
    out = sys.stdout.buffer
    out.write(pack('ready'))
    out.flush()
    for line in sys.stdin.buffer:
        try:
            require(line.endswith(b'\n'))
            msg = stream.update(parse(line))
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            msg = dict(status='invalid', possible=list(range(6)))
        out.write(pack(msg))
        out.flush()
    require(all(t == -1 for t in stream.last.values()))


if __name__ == '__main__':
    with models.threadpool_limits(limits=1):
        run()
