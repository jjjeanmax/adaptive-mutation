"""Same protocol as capture394, distinct seal for the full rerun after scorer failure."""
import importlib
import json
from pathlib import Path
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture394 as base
from capture394 import require, digest
import score394 as evaluator


def smoke():
    # Entire chain, including the no-model control which has no count accumulator.
    orig = base.prior.old.Service.run
    def brief(s,*args,**kw):
        return orig(s,2,'static',121212,2.38,'local',stage_seconds=.02,action_interval=.03,
                    repeat_episodes=True,episode_rest=.05,legit_interval=.08)
    base.prior.old.Service.run = brief
    try:
        model = base.fit()
        pair = {str(i):base.measure(0,0,2,model if i else None) for i in (0,1)}
        report = evaluator.score([(0,0,2,pair)],*model)
        require(len(report['blocks']) == 1)
        json.dumps(report)
        print("both branches scored")
    finally:
        base.prior.old.Service.run = orig


def retry(records,source,table):
    # Keep sealed events in RAM for diagnostics if an aggregate invariant fails.
    # No automatic changes to the protocol, inputs or arithmetic.
    while True:
        original = (HERE / 'score394.py').read_bytes()
        last = digest(records)
        try:
            return evaluator.score(records,source,table)
        except Exception:
            traceback.print_exc()
            print("stopped with sealed records held in memory",flush=True)
            for _ in range(900):
                updated = (HERE / 'score394.py').read_bytes()
                if updated != original:
                    check = subprocess.check_output(['git','show','HEAD:./score394.py'],cwd=HERE)
                    if updated.replace(b'\r\n',b'\n') == check:
                        break
                time.sleep(2)
            else:
                raise TimeoutError("no correction committed")
            require(last == digest(records))
            importlib.reload(evaluator)


if __name__ == "__main__":
    if sys.argv[1:] == ["--smoke"]:
        smoke()
    else:
        require(sys.argv[1:] == ["--run"])
        require(not (HERE/'seal394r.json').exists())
        require(not (HERE/'results394.json').exists())
        require((HERE/'seal394.json').exists())
        require(sys.version_info[:2]==(3,12))
        source,table = base.fit()
        signature = digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
        require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
        rows = []
        for i, (b,d,level) in enumerate(base.schedule()):
            pair = {}
            for active in (i%2,1-i%2):
                pair[str(active)] = base.measure(b,d,level,(source,table) if active else None)
            rows.append((b,d,level,pair))
            print("Completed pair",i+1,flush=True)
        seal = base.commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal394r.json')
        doc = retry(rows,source,table)
        require(digest(rows)==seal['observations'])
        with (HERE/'results394.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
            f.write('\n')
        print("scored",len(rows),flush=True)
