"""An ordinary scheduled reconciliation, with denied pre-release registration.

This is local SQLite data with a synthetic clock. It exercises no service or
authentication. The registry opens a batch only once its release is recorded.
The labels, registry and ledger stay outside the observer.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sqlite3
import sys

from capture261c import check, fit, a, verify_or_write, HERE, p, CompletionModel, TransitionHistory
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, OPEN

DEST = HERE/'routine261c.json'


def run_task(model,rules,waits,gap,hidden):
    observer = TransitionHistory(model,rules)
    conn = sqlite3.connect(':memory:',isolation_level=None)
    try:
        conn.executescript("""
            CREATE TABLE batch(ready INTEGER);
            INSERT INTO batch VALUES (0);
            CREATE TABLE items(units INTEGER);
            INSERT INTO items VALUES (10),(15),(13);
        """)
        last = 'waiting'
        receipt = ()
        proof = None
        for j in range(waits+1):
            at = (j+1)*gap
            name = 'batch'+str(j)
            call = Call(name,last,'POST',0,OPEN)
            observer.compare(at,call,receipt,proof=proof)
            if j==waits:
                conn.execute('UPDATE batch SET ready=1')
            ok = bool(conn.execute('SELECT ready FROM batch').fetchone()[0])
            next_key = 'registered' if ok else last
            proof = observer.close(Result(name,next_key,200 if ok else 401,False),ok)
            check(not observer.broken and ok==(j==waits))
            receipt = (Seen(name,next_key,at+1),)
            last = next_key
        check(last=='registered')
        reading = Call('ledger',last,'GET',0,0 if hidden else CATALOG)
        estimate = observer.compare(at+gap,reading,receipt,proof=proof)
        total = conn.execute('SELECT sum(units) FROM items').fetchone()
        check(total==(38,))
        observer.close(Result(reading.token,last,None if hidden else 200,False))
        check(not observer.broken)
        return estimate
    finally:
        conn.close()


def run():
    model = CompletionModel(json.loads(p.f.MODEL.read_bytes()))
    rules = fit.table()
    cells = defaultdict(Counter)
    for waits in (0,1,2,3,4,5,8,12):
        for gap in (25,100,150,250,251):
            for hidden in (False,True):
                masks = run_task(model,rules,waits,gap*1_000_000,hidden)
                for k,v in masks._asdict().items():
                    group = 'hidden' if hidden else 'seen'
                    band = 'eligible' if waits>=3 and gap<=250 else 'other'
                    for key in (group+'/'+k,group+'/'+band+'/'+k):
                        cells[key].update(n=1,correct=int(v==1),ambiguous=int(v.bit_count()>1),
                                          excluded=int(not v&1),only_q3=int(v==8))
    return dict(counts=cells,script=a.c.digest(Path(__file__)),corporate=None,delivery=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,run(),len(sys.argv)==2))
