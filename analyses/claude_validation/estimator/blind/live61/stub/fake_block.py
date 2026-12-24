"""Fake block process for the unit tests (synthetic, no model): canned replies in the live92 line format.

Run: python -I -B fake_block.py MODE N
MODE: ok | partial | garbage | exit | hang | noready | stderr | badprob | exit1end | linger. N: the request number
(1-based) where MODE acts.
ok: every request answered. partial: half a reply line without LF, exit code 3. garbage: a line that is not JSON,
then normal replies. exit: exit code 0 without a reply. hang: no reply, sleeps. noready: wrong ready line.
stderr: answers everything but writes one line to stderr at request N. badprob: at request N the answer has
probabilities that do not sum to 1 (well-formed line, rejected only by blind_timing.validated).
exit1end: answers everything, exits with code 1 at the end of its input (F5). linger: answers everything, then
ignores the end of its input and sleeps (killed by the consumer at stop, F5).
"""
import json
import sys
import time

PIN = '166e1946014adf3f954ed8a945e6a046a5f76147bd3e80543157ed8d0041d488'
mode, n = sys.argv[1], int(sys.argv[2])


def pack(v):
    return (json.dumps(v, ensure_ascii=True, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


out = sys.stdout.buffer
out.write(pack({'ready': '0' * 64 if mode == 'noready' else PIN}))
out.flush()
for i, raw in enumerate(sys.stdin.buffer, 1):
    req = json.loads(raw)
    ans = dict(possible=[0], reason='supported', probabilities=[1, 0, 0, 0, 0, 0])
    if i == n and mode == 'badprob':
        ans = dict(ans, probabilities=[.5, 0, 0, 0, 0, 0])
    reply = pack(dict(session=req['session'], task=req['task'], window=req['window'],
                      answers=dict(ordered=ans, background=ans)))
    if i == n and mode == 'partial':
        out.write(reply[:len(reply) // 2])
        out.flush()
        sys.exit(3)
    if i == n and mode == 'garbage':
        out.write(b'not json\n')
        out.flush()
        continue
    if i == n and mode == 'exit':
        sys.exit(0)
    if i == n and mode == 'hang':
        time.sleep(3600)
    if i == n and mode == 'stderr':
        sys.stderr.write('warning\n')
        sys.stderr.flush()
    out.write(reply)
    out.flush()
if mode == 'exit1end':
    sys.exit(1)
if mode == 'linger':
    time.sleep(3600)
