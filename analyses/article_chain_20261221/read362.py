"""Version origin before delivery. CPU-light logical replay, no elapsed times."""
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
sys.path.insert(0,str(HERE))
import trial359 as lab
from workflow_phase_review import task_read_from as rf

PROFILES = ('old','new','both','rollback','post_commit','lost_selector',
            'bracket','order','late','lost_trace','incomplete','wrong_attempt',
            'uncommitted','false_selector','hidden_tail')
NEGATIVE = ('false_selector','hidden_tail')


def init_db(con):
    con.executescript("""
        create table versions(seq integer primary key, v unique, value);
        create table buffer(op, attempt, slot, v, value, primary key(op,attempt,slot));
        create table outbox(op primary key, attempt, mid, seq unique, sink, v, value);
        create table read_log(op, attempt, slot, lo, hi);
        create table dispatch(op primary key, attempt, slot);
        create table picked(op primary key, attempt, slot);
        create trigger trace_copy after insert on dispatch begin
            insert into picked values(new.op,new.attempt,new.slot);
        end;
        create table receipt(op primary key, attempt, mid, seq, sink, v, value);
    """)



def materialize(con, task, profile, i):
    """Use the recorded snapshot as of a revision, even after a later write."""
    # The transaction order below has its own sequence, separate from the
    # caller's evidence-registration clock. Reads use an application history.
    def attempt(tag, rollback):
        con.execute('begin')
        many = profile in ('both','lost_selector','false_selector','wrong_attempt','rollback')
        if many:
            snapshots = [3,6]
            slot = int((i + rollback)%2)
        elif profile=='order':
            snapshots, slot = [3,4], 0
        else:
            snapshots, slot = [6 if profile in ('new','hidden_tail') else 3], 0
        for j,snapshot in enumerate(snapshots):
            con.execute("""insert into buffer select ?,?,?,v,value from versions
                     where seq<=? order by seq desc limit 1""",(task,tag,j,snapshot))
            lo,hi = snapshot,snapshot
            if profile=='bracket' or (profile=='order' and j==0):
                lo,hi = 3,6
            con.execute('insert into read_log values (?,?,?,?,?)',(task,tag,j,lo,hi))
        con.execute('insert into dispatch values(?,?,?)',(task,tag,slot))
        con.execute("""insert into outbox select b.op,b.attempt,?,?,'shared',b.v,b.value
            from buffer b join dispatch p using(op,attempt,slot) where b.op=?""",
            ('message-'+tag, 10+i, task))
        con.execute('rollback' if rollback else 'commit')
    if profile in ('rollback','wrong_attempt','uncommitted'):
        attempt('original',True)
    if profile!='uncommitted':
        attempt('final',False)


def prepare(rng, mode, profile):
    d = lab.assignment(rng,mode,3)
    _,work = d[:2]
    con = lab.initialize()
    init_db(con)
    book, _, cutoff = lab.build(con,d)
    opened = lab.now()
    assert con.execute("select v from records where k='first'").fetchone()
    history = [dict(endpoint='server',scope='item',access_ns=opened,target_ns=lab.now())]
    samples, uses, _, _ = zip(*(lab.start_job(con,mode,w,book.revision,book.batch,history)
                               for w in work))
    # One database-side outcome per operation. Serve two copies of the
    # identical resource page; select a page only for a registered operation.
    assert con.execute('select count(*) from activity').fetchone()==(lab.N,)
    con.execute("""insert into versions select 1,'one',v from records where k='first'""")
    con.execute("""insert into versions select 5,'two',v from records where k='first'""")
    commits, audits = [], []
    for i,use in enumerate(uses):
        op = use.job.token
        assert con.execute('select method from activity where task=?',
                           (use.job.receiver,)).fetchone()==(mode,)
        materialize(con,op,profile,i)
        # No version or message body is sent to the observer.
        row = con.execute('select attempt,mid,seq from outbox where op=?',(op,)).fetchone()
        if row is None:
            continue
        c = rf.Commit(use,*row,lab.now(),lab.now())
        commits.append(c)
        if profile=='lost_trace':
            continue
        spans = tuple(con.execute('select lo,hi from read_log where op=? and attempt=? '
                                  'order by slot',(op,c.attempt)))
        selected, = con.execute('select slot from picked where op=? and attempt=?',
                                 (op,c.attempt)).fetchone()
        if profile=='lost_selector':
            selected = None
        if profile=='false_selector':
            selected = 1-selected
        if profile=='wrong_attempt':
            c = replace(c,attempt='original',message='message-original')
        audits.append(rf.Audit(c,spans,selected,lab.now(),profile!='incomplete'))
    if profile=='post_commit':
        con.execute("insert into versions values (20,'three','page1')")
    entries = tuple(con.execute('select seq,v from versions order by seq'))
    if profile=='hidden_tail':
        entries = entries[:-1]  # Undeclared failure of the completeness witness.
    ledger = rf.Ledger(book.batch,book.resource,book.revision,entries,21,lab.now(),True)
    tick = lab.now()
    if profile=='late':
        audits = [replace(a,received=tick) for a in audits]
    rows = rf.estimate(book,cutoff,lab.SOURCES,lab.s.Journal(),lab.TTL,tick,
                       lab.observations(samples),uses,ledger,commits,audits)
    for job, answer in zip(book.jobs,rows,strict=True):
        assert answer['key']==job.key and answer['phases']==('q0',lab.REFERENCE[mode])
        assert bool(answer['error'])==(profile in ('late','incomplete','wrong_attempt'))
        assert not answer['automatic_defender_action_authorized']
    return con,profile,mode,book.jobs,rows


def digest(batches):
    raw = json.dumps([r[-1] for r in batches],sort_keys=True,default=vars)
    return sha256(raw.encode()).hexdigest()

def outcome(stats,label,options,observed):
    if not options:
        state = 'absent'
    elif observed not in options:
        state = 'excluded'
    elif len(options)==1:
        state = 'correct'
    else:
        state = 'uncertain'
    stats[label+'_'+state] += 1


def resolve(batches):
    tables = {}
    for con,profile,mode,jobs,rows in batches:
        # A separate consumer commits a receipt after the forecasts are sealed.
        # It reads the stored lineage and payload, never the projected candidates.
        con.execute('insert into receipt select * from outbox')
        actual = dict(con.execute("""select op,v from receipt where sink='shared'
                                    and value='page1' and attempt='final' and mid='message-final'"""))
        assert len(actual)==con.execute('select count(*) from receipt').fetchone()[0]
        c = tables.setdefault(profile,Counter())
        for job,row in zip(jobs,rows,strict=True):
            c['jobs'] += 1
            v = row['origin']
            # Same inputs are consistent with either task label. No attempt to
            # count the label challenge as an independently observed incident.
            for q in ('q0',lab.REFERENCE[mode]):
                c['labels_tested'] += 1
                c['excluded_labels'] += int(q not in row['phases'])
                c['single_labels'] += int(tuple(row['phases'])==(q,))
            if job.token not in actual:
                assert v is None and profile=='uncommitted'
                c['no_delivery'] += 1
                continue
            c['deliveries'] += 1
            truth = actual[job.token]
            c['version_'+truth] += 1
            # Same complete source log for the two naive head baselines,
            # even if audit evidence is missing or arrived too late.
            current, = con.execute('select seq from receipt where op=?',(job.token,)).fetchone()
            observed = con.execute('select seq,v from versions order by seq').fetchall()
            if profile=='hidden_tail':
                observed = observed[:-1]
            last = max(x for x in observed if x[0]<current)[1]
            seen = observed[-1][1]
            if v:
                assert v.head_at_commit==last and v.last_seen==seen
            outcome(c,'head',(last,),truth)
            outcome(c,'latest',(seen,),truth)
            outcome(c,'reads',v.read_candidates if v else None,truth)
            outcome(c,'projected',v.output_candidates if v else None,truth)
        if profile not in NEGATIVE:
            assert not c['projected_excluded']
        con.close()
    return tables


if __name__ == '__main__':
    commit, = sys.argv[1:]
    pilot = commit=='--smoke'
    lab.now = count(1000,100).__next__
    rng = Random(53 if pilot else int(commit,16))
    groups = [prepare(rng,mode,name) for name in PROFILES for mode in lab.MODES]
    stamp = dict(commit=commit,predictions=digest(groups),tasks=lab.N*len(groups))
    print(json.dumps(stamp),flush=True)
    if not pilot:
        for _ in range(600):
            if (HERE/'SEAL362.md').is_file():
                proof = subprocess.run(['git','show','HEAD:./SEAL362.md'],cwd=HERE,
                                       capture_output=True,check=False)
                if proof.returncode==0 and stamp['predictions'].encode() in proof.stdout:
                    break
            time.sleep(1)
        else:
            raise TimeoutError('missing forecast digest')
        assert digest(groups)==stamp['predictions']
    totals = resolve(groups)
    print(json.dumps(totals['both'] if pilot else totals,sort_keys=True))
