"""Linux CI preflight. No incident labels, networking or training archives."""
import json
from pathlib import Path
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import live92
from measure92 import PIN, load, SupportStream, predict, SOURCES


def main():
    words,base,vocabulary,heads=load(PIN)
    score=SupportStream(words,base,vocabulary)
    for k in range(4,9):
        t=k*.05
        batch=[dict(source='auth',occurred_s=t-.02,received_s=t-.01,success=True)]
        decisions=predict(score,heads,('synthetic','test'),t,batch,SOURCES)
        live92.require(len(decisions)==3 and all(len(d.probabilities)==6 for d in decisions))
    score.close(('synthetic','test'))
    report=live92.check_sample()
    live92.require(report['windows']==report['matching_rows']==12 and
                   report['matching_fingerprints']==24)
    if sys.platform.startswith('linux'):
        live92.require('CLOCK_MONOTONIC' in report['task_clock'] and time.get_clock_info('monotonic').monotonic)
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':
    main()
