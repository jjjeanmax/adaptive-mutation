"""Reproduce numeric pairs from issued observations before reading current outcomes."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
import random
import sys
import zlib

import live242b as x
from live242b import f, d, HERE, DEST, DUE, REPEATS, MODES, digest, require
from score240 import distribution

OUT = HERE/'score242b.json'


class Replay:
    def __init__(self,model):
        self.obs = x.start(model)
        self.early = self.obs['early']
        self.frames = {}
        self.arrays = {}

    def open(self,entry):
        slot,generation,who,issued,seen,at,ref = entry
        require(issued<=seen<at and who not in self.frames)
        for s in self.obs.values():
            d.seat(s,entry[:5])
        operand = self.arrays.setdefault(ref,tuple([1,2]))
        self.frames[who] = self.early.open_frame(slot='w'+str(slot),generation=generation,
                                                 operand=operand,at=at)

    def blind(self,j,t,predictions,priority):
        # No condition, true allocation, generated mask, current or future result.
        record = d.bind(j,dict(issued=t['issued'],bind=t['bind']))
        answers = {}
        previous = t['fields']
        for k in priority:
            p = predictions[k]
            if 'frame' in p:
                require(k=='early' and previous<p['observed']<=p['local_seen'])
                self.early.observe(token=d.token(j),frame=self.frames[p['frame']],
                                   operand=self.arrays[p['array']],at=p['observed'])
            params = {name:t[name] for name in ('accepted','entered','intake','source',
                                                 'before','fields')}
            params.update(local_seen=p['local_seen'],local_issue=p['local_issue'])
            a = d.local_answer(self.obs[k],record,j,params)
            require(previous<=p['local_seen']<p['local_issue']<p['emit']<p['read'])
            answers[k] = a
            previous = p['read']
        return answers

    def verify(self,j,row,order):
        a,b = row['predictions']['direct'],row['predictions']['early']
        t = row['inputs']
        require(row['reserved']<=t['issued']<=t['bind']<t['accepted']<=t['entered']<=t['fields'])
        require(max(a['read'],b['read'])<row['done']<=row['fresh'])
        refs = {w:self.arrays[n] if n is not None else None for w,n in row['refs']}
        source = t['source']
        generation,current = row['current']
        last = row['fresh']
        for mode in order:
            verified,permit,at,write,cell = row['actions'][mode]
            require(last<=verified<=at<=write<=row['finish']<row['closed'])
            last = write
            base = 'early' if mode=='early' else 'direct'
            read = row['predictions'][base]['read']
            state,bound,main,_ = row['masks'][base]
            if mode=='early':
                approved = self.early.usable(token=d.token(j),frame=self.frames.get(row['frame_use']),
                                             operand=self.arrays[row['array_use']],at=verified)
                eligible = approved
            else:
                approved = mode=='direct' or f.check(refs,self.arrays[row['operand']],current)
                eligible = (approved and state=='source' and bound==current and
                            source[1]==generation and main.bit_count()==1)
            require(permit is approved)
            applied = eligible and read<at<t['issued']+DUE
            require(cell==(row['at_issue']['amount'] if applied else 0))


def validate(row,j,case,value,second):
    observation = row['inputs']
    actual,used = row['at_issue'],row['at_use']
    changed = case in ('reopen','hidden')
    shared = case.startswith('shared')
    bad = case in ('source_error','swap','shared_error','common_fault')
    who = 1 if bad or case in d.CONDITIONS[5:] else d.prev.intended(j)
    slot,gen = int(who==1),1+int(who==2)
    require(actual==dict(who=who,slot=slot,generation=gen,amount=value,
                         owners=[2,1] if shared else [who]))
    expected = dict(actual,amount=second)
    if changed:
        expected.update(owners=[3],generation=3,who=3)
    require(used==expected)
    intake = 2 if bad or case in ('common_pair','common_all') else who
    if case in ('missing_accept','missing_both','old_seat','redirect_missing'):
        intake = None
    require(observation['source']==([0,2] if bad else [slot,gen]))
    require(observation['intake']==intake and observation['before']==d.alias(j))
    p = row['predictions']['early']
    expected_input = (None if case=='missing_frame' else 0 if case=='old_frame' else
                      2 if case=='common_fault' else who)
    require(p.get('frame')==expected_input)
    require(p.get('array')==(1 if shared else expected_input))
    presented = 2 if case=='common_fault' else None if case=='hidden' else used['who']
    require(row['frame_use']==presented)
    require(row['operand']==(1 if shared else who))
    require(row['array_use']==(2 if case=='common_fault' else row['operand']))
    require(row['current']==([3,3] if case=='reopen' else [2,2] if bad else [gen,who]))
    refs = {0:0,1:1} if j<4 else {1:1,2:2}
    if case=='reopen':
        refs = {1:1,3:2}
    if case in ('swap','common_fault'):
        refs = {1:2,2:1}
    if shared or case in ('lost_ref','old_ref'):
        refs[2] = 1 if shared else 0 if case=='old_ref' else None
    require(dict(row['refs'])==refs)
    if changed:
        require(row['done']<=row['retired']<row['fresh'])
    else:
        require(row['retired'] is None)


def measures(row):
    start = row['inputs']['issued']
    actual,used = row['at_issue'],row['at_use']
    stats,times = {},{}
    for mode in MODES:
        base = 'early' if mode=='early' else 'direct'
        p = row['predictions'][base]
        state,bound,main,_ = row['masks'][base]
        require((state=='source')==(bound is not None))
        _,_,at,write,cell = row['actions'][mode]
        correct = bound==actual['who']
        wrong = bound is not None and not correct
        single = main.bit_count()==1
        timely = p['read']<at<=write<min(start+DUE,row['finish'])
        emitted = p['emit']<min(start+DUE,row['retired'] or row['finish'])
        changed = cell!=0
        right = changed and correct and bound==used['who'] and timely and emitted
        stats[mode] = Counter(n=1,correct=int(correct),wrong=int(wrong),unknown=int(bound is None),
                              delivered=int(correct and emitted),single=int(single),full=int(main==63),
                              timely=int(timely),actual_use=int(changed),foreign=int(changed and bound!=used['who']),
                              right=int(right),unique_right=int(right and len(actual['owners'])==1),
                              late_use=int(changed and not timely),foreign_single=int(single and wrong),
                              valid_single=int(correct and single),conflict=int(state=='conflict'))
        times[mode] = dict(emit=p['emit']-start,read=p['read']-start,write=write-start)
    return stats,times


def compare(pair):
    c = Counter(n=1)
    for k in ('direct','checked'):
        for field in ('correct','wrong','right','foreign','unique_right'):
            delta = pair['early'][field]-pair[k][field]
            c[k+'_'+field+'_lost'] += int(delta<0)
            c[k+'_'+field+'_gained'] += int(delta>0)
    return c


def score(data,reps=REPEATS):
    require(data['pins']==x.pins())
    model = d.observe239.model()
    rng = random.Random(2410032)
    array = [rng.randrange(1<<24) for _ in range(8192)]
    value,second = max(array)-min(array),array[17]+array[23]
    stats = defaultdict(lambda:defaultdict(Counter))
    by_pair = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(list))
    require(len(data['runs'])==len(x.design(reps)))
    for run,(i,stage,case) in zip(data['runs'],x.design(reps)):
        order = list(x.ORDERS[i])
        priority = ['direct','early'] if i%2==0 else ['early','direct']
        require((run['order'],run['priority'],run['stage'],run['case'])==(order,priority,stage,case))
        seats = run['seats']
        seat_plan = [[0,1,0],[1,1,1],[0,2,2]] + ([[0,3,3]] if case=='reopen' else [])
        require([r[:3] for r in seats]==seat_plan)
        require([r[-1] for r in seats]==[0,1,1 if case.startswith('shared') else 2]+
                ([2] if case=='reopen' else []))
        require(len(run['rows'])==5+stage)
        replay = Replay(model)
        seen = set()
        for j,row in enumerate(run['rows']):
            if j==0:
                for record in seats[:2]:
                    replay.open(record)
            if j==4:
                require(run['rows'][3]['closed']<row['old_end']<seats[2][3])
                replay.open(seats[2])
            else:
                require(row['old_end'] is None)
            require(seats[1 if j<4 else 2][5]<row['reserved'])
            replies = replay.blind(j,row['inputs'],row['predictions'],priority)
            require(row['masks']==d.summary(replies))
            for mode,a in replies.items():
                require(d.seal(a)==row['predictions'][mode]['seal'])
            if row['retired'] is not None:
                require(replay.early.retire(replay.frames[2],at=row['retired']))
                if len(seats)==4:
                    require(row['retired']<seats[3][3] and seats[3][5]<row['fresh'])
                    replay.open(seats[3])
            replay.verify(j,row,order)
            is_target = j==4+stage
            scenario = case if is_target else 'normal'
            if j==4 and not is_target:
                if case.startswith('shared'):
                    scenario = 'shared'
                if case in ('old_ref','lost_ref'):
                    scenario = case
            validate(row,j,scenario,value,second)
            gaps = d.prev.close(replay.obs,j,dict(before=row['inputs']['before'],
                                             closed=row['closed']),row['at_issue'])
            require(gaps==row['gaps'])
            who = row['at_issue']['who']
            pair,delays = measures(row)
            if is_target:
                sections = ('targets',case,'sender_'+str(stage),
                            'actual_repeat' if who in seen else 'actual_first',
                            'joint' if case.startswith('shared') else 'unique',
                            'original' if case in f.CASES else 'added')
                for k,tm in delays.items():
                    for name,v in tm.items():
                        times[k][name].append(v)
            else:
                sections = ('setup',)
            for section in sections:
                by_pair[section].update(compare(pair))
                for k,c in pair.items():
                    stats[section][k].update(c)
            seen.add(who)
    return dict(counts=dict(stats),changes=dict(by_pair),
                target_ns={k:{field:distribution(v) for field,v in times[k].items()} for k in MODES})


def load():
    return json.loads(zlib.decompress(b64decode(DEST.read_bytes())))


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--write']))
    summary = dict(archive=digest(DEST),program=digest(x.Path(__file__)),**score(load()))
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    require(json.loads(OUT.read_bytes())==summary)
    print(summary['counts']['targets'],digest(OUT))
