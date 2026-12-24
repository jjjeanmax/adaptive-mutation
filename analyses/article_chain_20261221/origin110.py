"""Post-hoc origin audit of archived handle/watch. No estimator or network I/O."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import arrival109
from arrival109 import ROOT, check, digest, key, same, sequence, timing, unique

PINS = {
    'handle':'6601e5614a6d819598113f59f1489398d34df5e75e873e1f2cf33ab15da5cb40',
    'watch':'74ce394f919c211cad85ff3ff6fa93a401bcee7f58ec51cbcd2f000f442bad1b',
}
TASK = ('session','task','version')
HANDLE = ('dev','ino')
TOKEN = ('root','job','process')
IDENTITY = TASK + ('index','slot','root','operation')


def logs(name):
    folder = ROOT/('eve_'+name+'_measured')
    raw = (folder/'index.json').read_bytes()
    check(digest(raw)==PINS[name],'changed origin archive')
    pins = json.loads(raw)
    loaded = {}
    for filename,pin in pins.items():
        raw = (folder/filename).read_bytes()
        check(digest(raw)==pin,'journal digest')
        loaded[Path(filename).stem] = (json.loads(raw) if filename.endswith('.json') else
                                       [json.loads(v) for v in raw.splitlines()])
    check(loaded['public']['domain'].startswith('QPC/') and loaded['frozen']['pins']=={
        k:pins[k+'.jsonl'] for k in ('calls','predictions')}, 'coordinator seal')
    return loaded


def verified_calls(data, watch):
    peers = ['ledger','worker','sink','handle_audit','reader','service'] + (['events'] if watch else [])
    calls = data['calls']
    check(len(calls)==(22528 if watch else 18944) and set(c['peer'] for c in calls)==set(peers),
          'unexpected peer population')
    for peer in peers:
        sequence(data[peer])
        check(data[peer]==[c['reply'] for c in calls if c['peer']==peer],'guest disagreement')
    unique([c['request'] for c in calls],('nonce',))
    end = 0
    by_task = defaultdict(lambda:defaultdict(list))
    created = {}
    for call in calls:
        req,r = call['request'],call['reply']
        check(end<=call['sent_ns']<call['arrived_ns']<=data['frozen']['frozen_ns'],'coordinator order')
        end = call['arrived_ns']
        check(same(r,{k:v for k,v in req.items() if k not in ('data','payload')}),'identity echo')
        if call['peer']=='events':
            check(set(req)=={'op','nonce'} and req['op']=='drain','observer received other fields')
            for event in r['events']:
                check(set(event)=={'operation','previous','current','dev','ino','cookie'},'event projection')
                if event['previous'] is None:
                    check(event['cookie']==0 and event['operation'] not in created,'duplicate creation')
                    created[event['operation']] = (event,call)
            continue
        if req.get('op')!='close':
            by_task[key(r,TASK)][call['peer'],req.get('op')].append(call)
    check(len(created)==(1024 if watch else 0) and len(by_task)==1024,'missing operations')
    return by_task,created


def compare_routes(batch):
    """Ancillary check. Agreement with a directory is not an ownership proof."""
    (a,x),(b,y) = [(r['expected'],r['observed']) for r in batch]
    difference = int(a==x)+int(b==y)-int(a==y)-int(b==x)
    return 'tie' if difference==0 else 'registered' if difference>0 else 'exchanged'


def audit_one(name, data):
    watch = name=='watch'
    tasks,created = verified_calls(data,watch)
    outcomes = unique(data['outcomes'],('operation',))
    check(len(outcomes)==1024,'result population')
    roster = {(job['session'],task,v) for job in data['public']['jobs']
              for task in job['tasks'] for v in (1,2)}
    check(roster==tasks.keys(),'roster')
    groups = defaultdict(list)
    unique_values = defaultdict(set)
    agreed = Counter()
    for scope,batch in tasks.items():
        def one(peer,op):
            events = batch[peer,op]
            check(len(events)==1,'missing or duplicate proof')
            return events[0]
        issue = one('ledger','issue')
        launch = one('worker','launch')
        confirm = one('ledger','confirm')
        begin = one('reader','begin')
        opened = one('sink','open')
        audits = batch['handle_audit','audit']
        check(len(audits)==(2 if watch else 1),'audit count')
        scan = audits[0]
        read,work = batch['reader','deliver'],batch['worker','page']
        check(len(read)==len(work)==3,'page population')
        dispatch,first = read[0]['sent_ns'],read[0]['arrived_ns']
        order,running,r,opening,probe = (c['reply'] for c in (issue,launch,begin,opened,scan))
        operation = r['operation']
        result = outcomes[(operation,)]
        check(set(issue['request'])==set(TASK)|{'op','index','slot','nonce'}
              and set(launch['request'])==set(TASK)|{'op','root','job','nonce'}
              and set(begin['request'])=={'session','task','resource','op','nonce'}
              and set(read[0]['request'])=={'session','task','op','nonce'},
              'changed origin fields')
        check(r['parts']==0 and key(order,TOKEN[:2])==key(running,TOKEN[:2])
              and key(running,TOKEN)==key(confirm['reply'],TOKEN),'process claim')
        check(key(opening,IDENTITY)==key(probe,IDENTITY)==key(result,IDENTITY)
              and opening['root']==order['root'] and opening['operation']==operation
              and ('local' if order['ticket'] else 'review')==opening['expected'],'registered identity')
        check(key(opening,HANDLE)==key(probe,HANDLE)==key(result,HANDLE),'object mismatch')
        for k,value in [('operation',operation),('object',key(opening,HANDLE)),
                        *[(k,running[k]) for k in TOKEN]]:
            check(value not in unique_values[k],'reused identifier')
            unique_values[k].add(value)
        chain = [issue,launch,confirm,begin,opened]
        if watch:
            event,arrival = created[operation]
            check(key(event,HANDLE)==key(opening,HANDLE) and event['current']==probe['directory'],
                  'creation and directory disagree')
            chain.append(arrival)
        chain.extend([scan,read[0],work[0]])
        check(all(a['arrived_ns']<b['sent_ns'] for a,b in zip(chain,chain[1:])),'order of claims')
        for page,(part,proof) in enumerate(zip(read,work),1):
            x,y = part['reply'],proof['reply']
            check(x['parts']==y['part']==page and x['operation']==y['operation']==operation
                  and key(y,TOKEN)==key(running,TOKEN) and not set(TOKEN)&proof['request'].keys()
                  and x['sha256']==y['sha256']==digest(bytes.fromhex(proof['request']['data']))
                  and part['arrived_ns']<proof['sent_ns'],'process and operation')
        finish = one('sink','finish')
        check(key(finish['reply'],IDENTITY)==key(result,IDENTITY)
              and finish['request']['payload']==result['payload']
              and finish['reply']['sha256']==digest(bytes.fromhex(result['payload'])),'result mismatch')
        agreed['directory_changed_by_end'] += int(probe['directory']!=result['actual'])
        agreed['expected_matches_early'] += int(probe['directory']==opening['expected'])
        agreed['worker_link_before_read'] += int(work[0]['arrived_ns']<dispatch)
        agreed['worker_link_after_read_return'] += int(work[0]['arrived_ns']>first)
        groups[scope[0],scope[2]].append(dict(dispatch=dispatch,scan=scan['arrived_ns'],
            creation=arrival['arrived_ns'] if watch else None,
            worker=work[0]['arrived_ns'],expected=opening['expected'],observed=probe['directory']))
    check(len(groups)==512 and all(len(g)==2 for g in groups.values()),'concurrent pairs')
    pairs = list(groups.values())
    all_rows = [r for g in pairs for r in g]
    return dict(index_sha256=PINS[name],operations=len(all_rows),paired_openings=len(pairs),
                distinct={k:len(v) for k,v in unique_values.items()},creation_events=len(created),
                scan_to_read_ns=timing([r['dispatch']-r['scan'] for r in all_rows]),
                both_scans_to_first_read_ns=timing([min(r['dispatch'] for r in g)-
                    max(r['scan'] for r in g) for g in pairs]),
                creation_to_read_ns=timing([r['dispatch']-r['creation'] for r in all_rows]) if watch else None,
                read_to_worker_ns=timing([r['worker']-r['dispatch'] for r in all_rows]),
                route_comparison=Counter(compare_routes(g) for g in pairs),**agreed)


def earlier():
    """Distinguish identities returned to the coordinator from a second statement of ownership."""
    counts = {}
    for name in ('purpose','neighbor','prefix','crossed'):
        data = arrival109.logs(name)
        summary = arrival109.transfers(name,data)
        tokens = {x[k] for x in data['enroll'] for k in ('consumer','ticket')}
        check(len(tokens)==2*len(data['enroll']),'receiver tokens reused')
        counts[name] = dict(registered=summary['registered'],unique_receiver_tokens=len(tokens),
            read=summary['before_first_attested_read']['n'],
            probe_before_read=sum(bool(r['parts']) and r['available_ns']<r['parts'][0]['started_ns']
                                  for r in data['raw']))
    data = arrival109.logs('follow')
    summary = arrival109.follow(data)
    check(all(set(j)=={'resource','session','tasks'} and same(t,j) for j,t in
              zip(data['public']['jobs'],data['truth'],strict=True)),'roster changed')
    first_read = {key(c['reply']):c['sent_ns'] for c in data['calls'] if c['peer']=='reader'
                  and c['reply']['op']=='deliver' and c['reply']['parts']==1}
    sink = {key(c['reply']):c for c in data['calls'] if c['peer']=='consumer'
            and c['reply']['part']==1}
    check(sink.keys()==first_read.keys() and len(sink)==summary['operations'],'sink population')
    counts['follow'] = dict(roster_sessions=len(data['public']['jobs']), operations=len(sink),
        first_consumer_call_before_read=sum(c['sent_ns']<first_read[k] for k,c in sink.items()))
    for name in arrival109.POLICY_RUNS:
        data = arrival109.logs(name)
        summary = arrival109.policies(name,data)
        counts[name] = dict(operations=summary['operations'],
            operation_already_in_source_request=sum('operation' in c['request']
                for c in data['calls'] if c['peer']=='source'),
            operation_already_in_worker_request=sum('operation' in c['request']
                for c in data['calls'] if c['peer']=='worker'))
    return counts


def audit():
    return dict(earlier=earlier(),**{name:audit_one(name,logs(name)) for name in PINS})


if __name__=='__main__':
    print(json.dumps(audit(),sort_keys=True,indent=2))
