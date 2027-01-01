"""Audit one-step changes including the price of unannounced journal loss."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify462 import source, numbers, require
from verify470 import reference

REV = 'db17532c1bbf6f6093609c7e7d350c9b0fc00c32'
ARMS = ['none','check','notice','both','late','silent','silent_both','marked',
        'blind','fifth','fifth_both']
# E, E on transitions, E on entry to q1, E on q0, new E, removed E,
# staged candidates, incorrect completion in those candidates
EXPECTED = [
    (1261,79,67,1026,0,0,0,0),
    (1248,66,54,1026,0,13,18,0),
    (1237,55,43,1026,0,24,36,0),
    (1248,66,54,1026,0,13,18,0),
    (1261,79,67,1026,0,0,0,0),
    (1261,77,60,1028,7,7,275,268),
    (1254,72,60,1026,0,7,7,0),
    (1261,79,67,1026,0,0,0,0),
    (1261,79,67,1026,0,0,0,0),
    (956,61,49,778,0,0,0,0),
    (953,58,46,778,0,3,4,0),
]


def main():
    doc = source('470b',REV,'revision',('capture470.py','@phase_checks470.py',
                                       '@phase_handoff469.py','@phase_pending467b.py'))
    ref = reference('470','fd96ffc0ec1911a45f36e1e23bf2eb61561b078d271812b6d869b30aa06de866')
    require(doc['seal']['arms']==ARMS and doc['seal']['blocks']==324,'plan')
    require(len(doc['by'])==330 and len(doc['flags'])==45 and len(doc['session'])==55,'shape')
    for arm,expected in zip(ARMS,EXPECTED,strict=True):
        base = 'fifth' if arm.startswith('fifth') else 'none'
        totals,flags,sessions = Counter(),Counter(),Counter()
        for part,count in ref['counts'].items():
            key = part+'/'+arm
            session = doc['session'][key]
            require(set(session)<={'0','1','-1'} and sum(session.values())==count['sessions'],key)
            sessions.update(session)
            candidates = Counter(doc['flags'].get(key,{}))
            flags.update(candidates)
            require(0<=candidates['wrong_code']<=candidates['pending'],key)
            block = Counter()
            for q in range(6):
                line = key+'/'+str(q)
                row = Counter(doc['by'][line])
                prior = Counter(ref['by'][part+'/'+base+'/'+str(q)])
                require(row['n']==prior['n'] and row['t']==prior['t'],line)
                require(row['h']+row['e']==row['n'] and row['th']+row['te']==row['t'],line)
                require(0<=row['te']<=row['e'] and 0<=row['th']<=row['h'],line)
                require(row['diff']==row['added']+row['removed'],line)
                require(row['e']==prior['e']+row['added']-row['removed'],line)
                require(not row['added' if q==1 else 'removed'],line)
                if q==1:
                    old = ref['into1'][part+'/'+base+'/2']
                    require(row['n21']==old['n'] and row['e21']<=row['n21'],line)
                    if arm in ('both','notice','check'):
                        require(old['e']-row['e21']==prior['te']-row['te']==row['diff'],line)
                    totals['entry'] += row['te']
                if q==0:
                    totals['routine'] += row['e']
                if arm in ('none','fifth','late','marked','blind'):
                    require(not row['diff'],line)
                block.update(row)
            require(block['n']==count['assigned'] and block['diff']<=candidates['pending'],key)
            require(session.get('1',0)<=block['added'] and session.get('-1',0)<=block['removed'],key)
            totals.update(block)
        require(numbers(totals,'n t n21')==(231656,3464,41),arm)
        require(numbers(totals,'e te entry routine added removed')+
                numbers(flags,'pending wrong_code')==expected,arm)
        if arm in ('both','notice','check'):
            require(sessions['-1']==totals['removed'] and not sessions['1'],arm)
            require(not flags['routine'],arm)
    for part,values in zip(ref['counts'],[(5,3,2),(3,3,3),(141,6,5),(148,6,4),(870,36,29)],strict=True):
        b = doc['by'][part+'/both/1']
        a = doc['by'][part+'/notice/1']
        require((b['t'],b['te'],a['te'])==values,part)
    require(sha256((HERE/'results470b.json').read_text('utf8').encode()).hexdigest()==
            '208a8f11780b3b4a8d05641f548f89576110a6e9b5ca46fd81ab5b3870472fc1','digest')
    print('470b verified. 13 vs 24 corrections in 41 transitions q2 -> q1. No added q0 errors.')
    print('Delayed notice plus check: no gain. Silent check loss alone: 7 added and 7 removed.')


if __name__=='__main__':
    main()
