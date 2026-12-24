"""Stub block process (synthetic): relays live92.py --stream and dies inside one reply line.

Run: python -I -B partial_reply.py LIVE92_PY TASK_ID WINDOW
Starts live92.py --stream as its child (python -I -B), forwards the ready line, every request and every reply.
For the request of (TASK_ID, WINDOW) it writes only the first half of the real reply line (no LF), kills its
child and exits with code 3. Standard library only; it never computes an answer itself.
"""
import json
import subprocess
import sys

live, task, window = sys.argv[1], sys.argv[2], int(sys.argv[3])
child = subprocess.Popen([sys.executable, '-I', '-B', live, '--stream'], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE)
out = sys.stdout.buffer
try:
    out.write(child.stdout.readline())
    out.flush()
    for raw in sys.stdin.buffer:
        req = json.loads(raw)
        child.stdin.write(raw)
        child.stdin.flush()
        reply = child.stdout.readline()
        if (req.get('task'), req.get('window')) == (task, window):
            out.write(reply[:len(reply) // 2])
            out.flush()
            child.kill()
            child.wait(timeout=15)
            sys.exit(3)
        out.write(reply)
        out.flush()
    child.stdin.close()
    sys.exit(child.wait(timeout=15))
finally:
    if child.poll() is None:
        child.kill()
        child.wait(timeout=15)
