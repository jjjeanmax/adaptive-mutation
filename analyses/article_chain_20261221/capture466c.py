"""Preserve all original 466b pins. Re-align only the repeated input for 466."""
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture466b as base
from capture466b import (load,require,seal_digest,commit,RULES,MODES,score,audit,
                         fit,run,SOURCES,lines,hidden)


def align(key,m,shift):
    return (shift+27)%30 if (key[0],m)==('known','three') else shift


def replay(rows,smoke):
    for key,m,shift,row in lines(rows,smoke):
        yield key,m,align(key,m,shift),row


def capture(smoke):
    rows,records,pins=base.capture(smoke)
    if not smoke:
        require(seal_digest(pins)==load('seal466b.json')['observations'])
    # No recalculation on the new combinations or old archives.
    fits={src:fit([r for k,r in rows if k[0]!=src]) for src in SOURCES}
    patches=[]
    for i,(key,m,shift,row) in enumerate(lines(rows,smoke)):
        if key[0]!='known' or m!='three':
            continue
        corrected=align(key,m,shift)
        require(all(hidden(j,m,corrected)==((j+shift)%30<3) for j in range(len(row))))
        pred=run(fits[key[1]],[(o,k) for o,k,_ in row],m,corrected)
        record=zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1)
        pin=seal_digest((key,m,corrected,row,pred))
        patches.append((i,pin,record))
    return rows,records,pins,patches


def check(doc,smoke):
    audit(doc,smoke)
    for k,v in doc['original_shift'].items():
        require(k.startswith('known/three/') and v['n']==doc['by'][k]['n'])
    if not smoke:
        require(len(doc['original_shift'])==40 and len(doc['by'])==220)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results466c.json'
    mode=sys.argv[1]
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if mode=='--audit':
        doc=load(result.name)
        require(doc['seal']==load('seal466c.json'))
        check(doc,False)
        return
    if create:
        require(not result.exists() and not (HERE/'seal466c.json').exists())
    rows,records,pins,patches=capture(smoke)
    seal={}
    corrected=list(pins)
    for i,pin,record in patches:
        corrected[i]=pin
    if not smoke:
        meta=dict(rules=list(RULES),modes=list(MODES),changes=len(patches),previous=seal_digest(pins))
        seal=commit(corrected,meta,'seal466c.json') if create else load('seal466c.json')
        require(seal['blocks']==len(pins)==2320 and seal['observations']==seal_digest(corrected)
                and seal['previous']==seal_digest(pins) and seal['changes']==len(patches)==256)
    original=score(rows,records,pins,smoke)
    for i,pin,record in patches:
        records[i]=record
    # Change only the iterator used for scoring. The old code and plan are pinned.
    try:
        base.lines=replay
        actual=score(rows,records,corrected,smoke)
    finally:
        base.lines=lines
    old={}
    for k,v in original['by'].items():
        if k.startswith('known/three/'):
            old[k]=v
        else:
            require(actual['by'][k]==v)
    doc=dict(seal=seal,original_shift=old,**actual)
    check(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print(doc['by']['new/full/mix/q1'])


if __name__=='__main__':
    main()
