"""Shadow estimates before delivery. No disk databases, network or real clocks.

Run with --smoke or a frozen commit id. In the latter case the in-memory
process waits for an independently recorded digest before resolving writes.
"""
from collections import Counter
from dataclasses import replace
from hashlib import sha256
from itertools import count
import json
from pathlib import Path
from random import Random
import subprocess
import sys
import time

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import trial359 as lab
from workflow_phase_review import task_use_envelope as u

DESIGNS = ('same', 'switched', 'both', 'later', 'tie', 'optional', 'optional_then_other',
           'same_role', 'old_only', 'other_job', 'missing', 'incomplete', 'late',
           'no_guarantees', 'false_guarantee', 'wrong_directory')
INVALID = ('false_guarantee', 'wrong_directory')


def design(name, job, version, peers):
    a, b, c = peers  # first two are interchangeable for role, not identity
    def write(dest, v=version, op=job.token):
        return op, v, dest
    first = (True, write(a))
    return {
        'same': (first,),
        'switched': ((True,write(c)),),
        'both': ((True,write(a),write(c)),),
        'later': (first, (True,write(c))),
        'tie': ((False,write(a),write(c)),first),
        'optional': ((False,write(a)),),
        'optional_then_other': ((False,write(a)),(True,write(c))),
        'same_role': ((False,write(a)),(True,write(b))),
        'old_only': ((True,write(c,'old')),),
        'other_job': (first,),
        'missing': (first,),
        'incomplete': (first,(True,write(c))),
        'late': (first,),
        'no_guarantees': ((False,write(c)),),
        'false_guarantee': (first,(False,write(c))),
        'wrong_directory': (first,)
    }[name]


def setup(rng, mode, name):
    d = lab.assignment(rng,mode,3)
    _, work, _, assigned = d[:4]
    con = lab.initialize()
    con.executescript("""
        create table mapping(dest primary key, role);
        create table output(op primary key, v, body);
        create table staged(task, seq, required, op, v, dest, body);
        create table accepted(seq, op, v, dest, body);
    """)
    book, _, cutoff = lab.build(con,d)
    dests = tuple('%032x' % rng.getrandbits(128) for _ in range(4))
    con.executemany('insert into mapping values(?,?)',
                    zip(dests, ('ticket','ticket','case','case')))
    directory = u.Directory('index', lab.now(), book.batch, tuple(
        con.execute('select dest,role from mapping')), True)
    if name == 'wrong_directory':
        directory = replace(directory, roles=tuple(
            (k,'case' if v=='ticket' else 'ticket') for k,v in directory.roles))
    opened = lab.now()
    assert con.execute("select v from records where k='first'").fetchone()
    history = [dict(endpoint='server',scope='item',access_ns=opened,target_ns=lab.now())]
    samples, uses, _, bodies = zip(*(lab.start_job(con, mode, w, book.revision, book.batch, history)
                                    for w in work))
    con.executemany('insert into output values(?,?,?)',
                    [(j.token, 'current', lab.encode(body)) for j,body in zip(book.jobs,bodies)])
    products, queues = [], []
    for i, (job, use, slot) in enumerate(zip(book.jobs,uses,assigned)):
        v, = con.execute('select v from output where op=?',(job.token,)).fetchone()
        p = u.Product(use, v, lab.now())
        products.append(p)
        peers = dests[:3] if slot.ticket else (*dests[2:],dests[0])
        entries = design(name,job,v,peers)
        for n,(required,*writes) in enumerate(entries):
            for op, version, dest in writes:
                con.execute("""insert into staged select ?,?,?,op,?,?,
                    case when v=? then body else 'previous' end from output where op=?""",
                    (job.token,n,required,version,dest,version,op))
        blocks = []
        for n, flag in con.execute('select distinct seq,required from staged where task=? '
                                   'order by seq',(job.token,)):
            writes = tuple(con.execute('select op,v,dest from staged where task=? and seq=? '
                                       'order by rowid',(job.token,n)))
            blocks.append(u.Block(bool(flag),writes))
        if name != 'missing':
            queues.append(u.Queue(p, directory.revision, tuple(blocks), name!='incomplete', lab.now()))
    if name == 'other_job':
        shared = tuple(b for q in queues for b in q.blocks)
        queues = [replace(q, blocks=shared) for q in queues]
    tick = lab.now()
    if name == 'late':
        queues = [replace(q,received=tick) for q in queues]
    answers = u.estimate(book,cutoff,lab.SOURCES,lab.s.Journal(),lab.TTL,tick,
                         lab.observations(samples),uses,products,queues,directory)
    for job, answer in zip(book.jobs,answers,strict=True):
        assert answer['key']==job.key and answer['base']==('q0',lab.REFERENCE[mode]), answer
        assert bool(answer['error']) == (name in ('incomplete','late')), answer
        assert not answer['automatic_defender_action_authorized']
    return con, name, mode, book.jobs, assigned, answers

def digest(groups):
    def canonical(x):
        if isinstance(x,frozenset):
            return sorted(x)
        return vars(x)
    return sha256(json.dumps([g[-1] for g in groups],default=canonical,sort_keys=True).encode()).hexdigest()


def deliver(con, name, jobs, flipped):
    for i,job in enumerate(jobs):
        for seq, guaranteed in con.execute('select distinct seq,required from staged where task=? '
                                           'order by seq',(job.token,)).fetchall():
            commit = guaranteed or (i%2 == flipped)
            if name == 'false_guarantee':
                commit = not guaranteed
            con.execute('begin')
            con.execute('insert into accepted select seq,op,v,dest,body from staged '
                        'where task=? and seq=?',(job.token,seq))
            con.execute('commit' if commit else 'rollback')


def outcomes(con, job):
    rows = con.execute("""select a.seq,a.dest,m.role from accepted a join mapping m using(dest)
        join output o using(op,v,body) where a.op=? order by a.seq""",(job.token,)).fetchall()
    for part in (rows[:0] if not rows else [r for r in rows if r[0]==rows[0][0]], rows):
        yield {r[1] for r in part}, {r[2] for r in part}


def score(counter, answer, assigned, mode, horizon, actual):
    ids, roles = actual
    truth = {'q0' if role=='ticket' else lab.REFERENCE[mode] for role in roles}
    counter['n'] += 1
    counter[('empty','single','mixed')[len(truth)]] += 1
    evidence = answer['horizons']
    if evidence is not None:
        h = evidence[int(horizon=='all')]
        counter['bounded'] += 1
        for key, observed, b in [('receivers',ids,h.destinations), ('roles',roles,h.roles)]:
            if not (b.certain <= observed <= b.possible and (observed or b.empty_possible)):
                counter[key+'_outside'] += 1
    for label, estimate in (('diagnostic',answer[horizon]), ('first',answer['first']),
                            ('appointment',('q0' if assigned.ticket else lab.REFERENCE[mode],))):
        if len(estimate)==1:
            counter[label+('_correct' if set(estimate)==truth else '_wrong')] += 1
        else:
            counter[label+'_uncertain'] += 1


def resolve(groups):
    totals = {}
    for con,name,mode,jobs,assigned,answers in groups:
        for flip in range(2):
            con.execute('delete from accepted')
            deliver(con,name,jobs,flip)
            for job,answer,slot in zip(jobs,answers,assigned,strict=True):
                for horizon,result in zip(('first','all'),outcomes(con,job),strict=True):
                    c = totals.setdefault(name,{}).setdefault(horizon,Counter())
                    score(c,answer,slot,mode,horizon,result)
        con.close()
    for name in set(totals)-set(INVALID):
        for h in totals[name].values():
            assert not (h['diagnostic_wrong'] or h['receivers_outside'] or h['roles_outside'])
    return totals


if __name__ == '__main__':
    commit, = sys.argv[1:]
    pilot = commit == '--smoke'
    lab.now = count(1000,100).__next__
    rng = Random(31 if pilot else int(commit,16))
    groups = [setup(rng,mode,name) for mode in lab.MODES for name in DESIGNS]
    stamp = dict(commit=commit,predictions=digest(groups),tasks=len(groups)*lab.N)
    print(json.dumps(stamp),flush=True)
    if not pilot:
        seal = HERE/'SEAL361.md'
        for _ in range(600):
            if seal.is_file():
                proof = subprocess.run(['git','show','HEAD:./SEAL361.md'],cwd=HERE,
                                       capture_output=True,check=False)
                if proof.returncode==0 and stamp['predictions'].encode() in proof.stdout:
                    break
            time.sleep(1)
        else:
            raise TimeoutError('no public forecast digest')
        assert digest(groups)==stamp['predictions']
    totals = resolve(groups)
    print(json.dumps(totals if not pilot else totals['later'],sort_keys=True))
