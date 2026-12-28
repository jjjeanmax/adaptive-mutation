"""One record per archived trial and mask, not independent samples."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib
from base64 import b64encode,b64decode

import capture261c as live
from capture261c import a, check, HERE, old
from score259 import groups, reference, tally, intervals, opportunities
from score260c import compare
from score261b import digest

LOCK = '122f2581660c6f5f90eeac674474514c1156e3c354085a62db3c9ae4fffb6acf'
DEST = HERE/'score261c.zb64'
INDEX = HERE/'overview261c.json'


def score(root):
    check(a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    original = json.loads(old.DEST.read_bytes())
    check(saved['pins']==live.pins() and saved['arms']==list(live.ARMS))
    calls = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(Counter))
    transitions = defaultdict(Counter)
    details = defaultdict(list)
    contrasts = defaultdict(Counter)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        pairs,first = groups(refs)
        spans = [s for s in intervals(rec,refs) if s[0]=='change']
        scratch = old.unpack(original['records'].pop(f'{i}/clean'))
        clean = [r[0] for r in scratch]
        bursts = [r[0] for r in old.unpack(original['records'].pop(f'{i}/both_bursts'))]
        for mode in live.MODES:
            rows = live.unpack(saved['records'].pop(f'{i}/{mode}'))
            control = [r[0] for r in rows]
            check(len(refs)==len(rows)==len(scratch))
            if mode=='clean':
                check(control==clean)
            if mode=='both_bursts/0':
                check(control==bursts)
            cache = {}
            for j,(arm,masks) in enumerate(zip(live.ARMS,zip(*rows,strict=True),strict=True)):
                name = mode+'/'+arm
                if j and (j-1)%3:
                    base_pos = j-(j-1)%3
                    for y,(row,r) in enumerate(zip(rows,refs,strict=True)):
                        if row[base_pos]!=row[j]:
                            check(row[base_pos]==10 and row[j]==8)
                            contrasts[name].update(n=1,correct=int(r[3]==3),
                                new_exclusion=int(r[3]==1),first=int(y in first),
                                routine_hypothesis_wrong_single=1,
                                routine_hypothesis_originally_excluded=1)
                if masks not in cache:
                    part = defaultdict(Counter)
                    tally(part,refs,masks,control,scratch,pairs,first)
                    comp = compare(refs,clean,masks)
                    episodes = Counter()
                    for _,q,start,end,indices in spans:
                        episodes.update(opportunities(refs,masks,indices,q,start,end,False))
                    cache[masks] = part,comp,episodes
                part,comp,episodes = cache[masks]
                transitions[name].update(episodes)
                for k,v in part.items():
                    if k not in ('last','before_last'):
                        calls[name][k].update(v)
                for k,v in comp.items():
                    changes[name][k].update(v)
                details[name].append([[part[f'q{q}'][key] for key in ('n','correct','excluded')]
                                      for q in range(6)])
    check(not saved['records'] and not original['records'])
    passed = {}
    decision = {}
    for key,runs in details.items():
        full = [run for run in runs if all(n for n,_,_ in run)]
        cell = calls[key]
        check(len(full)==4 and cell['all']['n']==6088 and cell['first']['n']==93)
        check(cell['pairs']['n']==524 and cell['pair_q3']['n']==3)
        check(transitions[key]['n']==108 and transitions[key]['any_before']==90)
        passed[key] = sum(all(5*h>=4*n and n>=20*lost for n,h,lost in run) for run in full)
        if not key.startswith('clean/'):
            decision[key] = (passed[key]==4 and not changes[key]['all']['new_exclusion']
                             and not cell['first']['loss'] and not cell['pairs']['loss'])
    return dict(calls=calls,full_pass_without_time=passed,per_run_n_h_e=details,
                compared_to_clean=changes,qualifies_before_time=decision,changes=transitions,
                script=a.c.digest(Path(__file__)),seal=LOCK,primary_delivery=None,
                contrasts=contrasts,corporate=None)


def summary(s):
    views = {}
    for arm in live.ARMS:
        passed = []
        for offset in range(0,800,100):
            for mode in ('both_single','both_bursts'):
                k = f'{mode}/{offset}/{arm}'
                w = s['calls'][k]
                gate = s['qualifies_before_time'][k]
                passed.append(int(gate))
                views[k] = [w['all']['correct'],w['all']['excluded'],
                    s['compared_to_clean'][k]['all']['new_exclusion'],
                    w['first']['correct'],w['first']['loss'],w['pairs']['correct'],
                    w['pairs']['loss'],w['pair_q3']['correct'],s['full_pass_without_time'][k],
                    s['changes'][k]['positive_correct'],int(gate)]
        views[arm] = [sum(passed[:8]),sum(passed[8:])]
    return dict(seal=LOCK,sha256=digest(s),
                columns=['correct','excluded','new_vs_clean','first','first_lost',
                         'pairs','pairs_lost','q3_pairs','full_pass','room_before_end','passed'],
                views=views,per_arm=['passed_original_8','passed_additional_8'],
                primary_delivery=None,corporate=None)


def read():
    result = json.loads(zlib.decompress(b64decode(DEST.read_bytes().strip(),validate=True)))
    check(summary(result)==json.loads(INDEX.read_bytes()))
    return result


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(Path(sys.argv[1]))
    if len(sys.argv)==3:
        check(not DEST.exists() and not INDEX.exists())
        blob = json.dumps(result,sort_keys=True,separators=(',',':')).encode('ascii')
        DEST.write_bytes(b64encode(zlib.compress(blob,9))+b'\n')
        INDEX.write_bytes((json.dumps(summary(result),sort_keys=True,indent=2)+'\n').encode())
    check(result==read())
    print(digest(result))
