"""Calibrate permission to narrow incomplete histories on two validation sets."""
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from collections import Counter
from burst426c import train, digest, require, Compatible, forecast, assess
from calibrate364 import read_set
from phase_request_calibrated import Calibration

ARMS=('partial','restore','support','typed','calibrated')
REF=(0,0,0,2,2)


def fit_gate(models):
    model=Compatible(models['3/mode'],models['3/union'])
    gate=Calibration()
    # Enumerate gap positions inside each three-entry history.
    # No condition on the true role or on phase transitions.
    n=Counter()
    for name,key,_,_,_,lines in read_set('validation'):
        cohort=('r04','r05').index(name)
        n[name]+=1
        for line in lines:
            history=()
            for op,code,truth in line:
                for distance in range(1,len(history)+1):
                    for width in (1,4):
                        k=len(history)-distance
                        start=max(0,k+1-width)
                        gap=history[:start]+(None,)*(k+1-start)+history[k+1:]
                        typed=gap[:k]+((history[k][0],None),)+gap[k+1:]
                        before,after=model.query(gap,op),model.query(typed,op)
                        if after.bit_count()==1 and after & before:
                            gate.record(cohort,key,op,before,after,truth=truth,preparation=False)
                history=(*history[-2:],(op,code))
    require(n=={'r04':12,'r05':36})
    return gate.freeze()


def run():
    models,_,pin=train()
    require(pin==json.loads((HERE/'seal424c.json').read_bytes())['tables'])
    gate=fit_gate(models)
    doc={'tables':pin,'accepted':len(gate.keys),'gate':digest(sorted(gate.keys)),'cases':{}}
    for width in (1,4):
        for hide in (False,True):
            rows,n=forecast(width,hide,models,gate)
            signature=digest(rows)
            out=assess(rows,ARMS,REF)
            name=f'{width}-{int(hide)}'
            ref=json.loads((HERE/'burst426c.json').read_bytes())['cases'][name]['counts']
            require(all(out[k]==v for k,v in ref.items()))
            out={k:v for k,v in out.items() if k.endswith('/calibrated')}
            doc['cases'][name]=dict(distinct=n,forecasts=signature,counts=out)
            print(name, n, out['after/calibrated'],flush=True)
            del rows
    path=HERE/'burst426d.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    else:
        require(not sys.argv[1:] and doc==json.loads(path.read_bytes()))


if __name__=='__main__':
    run()
