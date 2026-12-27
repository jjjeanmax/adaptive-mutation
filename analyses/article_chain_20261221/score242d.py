"""Independent prefix replay via public observe242, without calling WorkerInstance."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
import random
import sys
import zlib

import live242d as x
from live242d import b, d, HERE, DEST, DUE, REPEATS, MODES, digest, require
from score240 import distribution

OUT = HERE/'score242d.json'


class Replay:
    def __init__(self,model):
        self.obs = x.start(model)
        self.frames = {mode:{} for mode in MODES}
        self.arrays = {}

    def open(self,entry):
        slot,generation,who,issued,seen,at,internal,ref = entry
        require(issued<=seen<at<internal)
        operand = self.arrays.setdefault(ref,tuple([1,2]))
        for mode,stamp in zip(MODES,(at,internal)):
            require(who not in self.frames[mode])
            s = self.obs[mode]
            d.seat(s,entry[:5])
            self.frames[mode][who] = s.open_frame(slot='w'+str(slot),generation=generation,
                                                  operand=operand,at=stamp)

    def blind(self,j,t,events,priority):
        # Only the observed pre-issue data and the earlier closed prefix.
        record = d.bind(j,dict(issued=t['issued'],bind=t['bind']))
        answers = {}
        for mode in priority:
            p = events[mode]
            s = self.obs[mode]
            if 'observed' in p:
                require(t['fields']<=p['observed']<=p['local_seen'])
                if mode=='worker':
                    frame = self.frames[mode][p['entry']]
                    operand = frame.operand
                else:
                    frame = self.frames[mode][p['frame']]
                    operand = self.arrays[p['array']]
                s.observe(token=d.token(j),frame=frame,operand=operand,at=p['observed'])
            params = {name:t[name] for name in ('accepted','entered','intake','source',
                                                 'before','fields')}
            params.update(local_seen=p['local_seen'],local_issue=p['local_issue'])
            answers[mode] = d.local_answer(s,record,j,params)
        return answers

    def process(self,j,row,order,priority):
        # Do not expose masks, hashes, issue outcomes, or later events to replay.
        events = {k:{name:v for name,v in record.items() if name not in ('seal','emit','read')}
                  for k,record in row['predictions'].items()}
        answers = self.blind(j,row['inputs'],events,priority)
        require(d.summary(answers)==row['masks'])
        previous = row['inputs']['fields']
        for k in priority:
            p = row['predictions'][k]
            require(d.seal(answers[k])==p['seal'])
            require(previous<=p.get('observed',p['local_seen'])<=p['local_seen'])
            require(p['local_seen']<p['local_issue']<p['emit']<p['read'])
            previous = p['read']
        require(previous<row['done'])

    def verify(self,j,row,order):
        t = row['inputs']
        require(row['reserved']<=t['issued']<=t['bind']<t['accepted']<=t['entered']<=t['fields'])
        require(row['done']<=row['fresh'])
        last = row['fresh']
        for mode in order:
            verified,permit,at,write,cell = row['actions'][mode]
            require(last<=verified<=at<=write<=row['finish']<row['closed'])
            last = write
            read = row['predictions'][mode]['read']
            if mode=='worker':
                frame = self.frames[mode].get(row['worker_use'])
                operand = frame.operand if frame is not None else None
            else:
                frame = self.frames[mode].get(row['frame_use'])
                operand = self.arrays[row['array_use']]
            allowed = self.obs[mode].usable(token=d.token(j),frame=frame,operand=operand,at=verified)
            require(permit is allowed)
            applied = allowed and read<at<t['issued']+DUE
            require(cell==(row['at_issue']['amount'] if applied else 0))


def validate(row,j,case,value,second):
    observation = row['inputs']
    actual,used = row['at_issue'],row['at_use']
    changed = case in ('reopen','hidden')
    shared = case.startswith('shared')
    bad = case in ('source_error','swap','shared_error','common_fault')
    who = 1 if bad or case in d.CONDITIONS[5:] else d.prev.intended(j)
    if case in ('misregistered','misregistered_close'):
        who = 3
    slot,gen = who%2,1+int(who>=2)
    require(actual==dict(who=who,slot=slot,generation=gen,amount=value,
                         owners=[2,1] if shared else [who]))
    expected = dict(actual,amount=second)
    if changed:
        expected.update(owners=[3],generation=3,who=3)
    require(used==expected)
    label = 5-who if case in x.EXTRA else who
    intake = 2 if bad or case in ('common_pair','common_all') else label
    if case in ('missing_accept','missing_both','old_seat','redirect_missing'):
        intake = None
    require(observation['source']==([0,2] if bad else [slot,gen]))
    require(observation['intake']==intake and observation['before']==d.alias(j))
    p = row['predictions']['copy']
    expected_input = (None if case=='missing_frame' else 0 if case=='old_frame' else
                      2 if case=='common_fault' else label)
    require(p.get('frame')==expected_input)
    require(p.get('array')==(1 if shared else who if case in x.EXTRA else expected_input))
    require(row['predictions']['worker']['entry']==label)
    after = None if case=='hidden' else 3 if case=='reopen' else label
    require(row['worker_use']==after)
    require(row['frame_use']==(2 if case=='common_fault' else after))
    require(row['array_use']==(2 if case=='common_fault' else 1 if shared else who))
    require(row['feedback']==(label if case=='misregistered_close' else who))
    if changed:
        require(row['done']<=row['retired'][0]<=row['retired'][1]<row['fresh'])
    else:
        require(row['retired'] is None)



def measures(row):
    start = row['inputs']['issued']
    actual,used = row['at_issue'],row['at_use']
    stats,times = {},{}
    for mode in MODES:
        base = mode
        p = row['predictions'][base]
        state,bound,main,_ = row['masks'][base]
        require((state=='source')==(bound is not None))
        _,_,at,write,cell = row['actions'][mode]
        correct = bound==actual['who']
        wrong = bound is not None and not correct
        single = main.bit_count()==1
        timely = p['read']<at<=write<min(start+DUE,row['finish'])
        emitted = p['emit']<min(start+DUE,row['retired'][0] if row['retired'] else row['finish'])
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


def compare(pair,row):
    c = Counter(n=1)
    for field in ('correct','wrong','right','foreign','unique_right'):
        delta = pair['worker'][field]-pair['copy'][field]
        c[field+'_lost'] += int(delta<0)
        c[field+'_gained'] += int(delta>0)
    a,b = (row['masks'][m] for m in MODES)
    c.update(changed_state=int(a[:2]!=b[:2]),changed_masks=int(a[2:]!=b[2:]),
             changed_cell=int(row['actions']['worker'][-1]!=row['actions']['copy'][-1]))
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
        order = list(MODES if (i//2+i)%2==0 else MODES[::-1])
        priority = list(MODES if i%2==0 else MODES[::-1])
        require((run['order'],run['priority'],run['stage'],run['case'])==(order,priority,stage,case))
        seats = run['seats']
        seat_plan = [[0,1,0],[1,1,1]]
        seat_plan += ([[0,2,3],[1,2,2]] if case in x.EXTRA else [[0,2,2]])
        if case=='reopen':
            seat_plan.append([0,3,3])
        require([r[:3] for r in seats]==seat_plan)
        require([r[-1] for r in seats]==[0,1,1 if case.startswith('shared') else 2]+
                ([2] if case=='reopen' else [3] if case in x.EXTRA else []))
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
                if case in x.EXTRA:
                    replay.open(seats[3])
            else:
                require(row['old_end'] is None)
            require(seats[1 if j<4 else 3 if case in x.EXTRA else 2][6]<row['reserved'])
            replay.process(j,row,order,priority)
            if row['retired'] is not None:
                for k,at in zip(MODES,row['retired'],strict=True):
                    require(replay.obs[k].retire(replay.frames[k][2],at=at))
                if len(seats)==4:
                    require(row['retired'][1]<seats[3][3] and seats[3][6]<row['fresh'])
                    replay.open(seats[3])
            replay.verify(j,row,order)
            is_target = j==4+stage
            scenario = case if is_target else 'normal'
            if j==4 and not is_target:
                if case.startswith('shared'):
                    scenario = 'shared'
                if case in x.EXTRA:
                    scenario = case
            validate(row,j,scenario,value,second)
            gaps = d.prev.close(replay.obs,j,dict(before=row['inputs']['before'],
                                             closed=row['closed']),dict(who=row['feedback']))
            require(gaps==row['gaps'])
            who = row['at_issue']['who']
            pair,delays = measures(row)
            if is_target:
                sections = ['targets',case,'sender_'+str(stage),
                            'actual_repeat' if who in seen else 'actual_first',
                            'joint' if case.startswith('shared') else 'unique',
                            'original' if case in b.CASES else 'added']
                if case in x.EXTRA:
                    sections.append(case+'_'+str(stage))
                elif case not in ('common_fault','missing_frame','old_frame'):
                    sections.append('unchanged')
                for k,tm in delays.items():
                    for name,v in tm.items():
                        times[k][name].append(v)
            else:
                sections = ['setup']
            for section in sections:
                by_pair[section].update(compare(pair,row))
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
