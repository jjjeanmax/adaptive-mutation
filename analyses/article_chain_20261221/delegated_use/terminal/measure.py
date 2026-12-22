"""Private connection provided by lab owner. Archive contains only synthetic data."""
from hashlib import sha256
from pathlib import Path
import sys
from time import perf_counter_ns as now
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from local import check, json, encode
import verify


def requests():
    rows, logs = verify.read(HERE.parent/'records')
    check(verify.summarize(rows,logs)==json.loads((HERE.parent/'result.json').read_bytes()))
    for r in rows:
        rec = r['records']
        permission, use = verify.reference(rec)
        parts = rec[-1]['reply']['result']
        yield dict(op=rec[0]['request']['op'],permission=permission,actual=use,
                   selected=r['answer']['checked']['phases']==['q0'],
                   payload=json.dumps([hit or x for x,hit,obj in parts],separators=(',',':')))


def code():
    return {f:sha256((HERE/f).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
            for f in ('local.py','measure.py','PLAN.md')}


def collect(client):
    jobs = list(requests())
    out = HERE/'records'
    out.mkdir(exist_ok=False)
    (out/'code.json').write_bytes(encode(code()))
    folder = '.lab02-orders-'+uuid4().hex
    with client.open_sftp() as channel:
        channel.get_channel().settimeout(25)
        channel.mkdir(folder,mode=0o700)
        raw = (HERE/'local.py').read_bytes().replace(b'\r\n',b'\n')
        with channel.file(folder+'/local.py','wx') as script:
            script.write(raw)
        with channel.file(folder+'/local.py','rb') as script:
            check(script.read()==raw)
        inp,output,err = client.exec_command(
            f'cd {folder} && umask 077 && python3 -I -B -u local.py',timeout=30)
        try:
            check(output.readline(50)=='ready\n')
            with (out/'coordinator.jsonl').open('xb') as log:
                for req in jobs:
                    begin = now()
                    inp.write(encode(req))
                    inp.flush()
                    result = json.loads(output.readline(8192))
                    end = now()
                    check(result['op']==req['op'])
                    log.write(encode(dict(begin=begin,end=end,reply=result)))
        finally:
            inp.close()
        check(output.read()==b'' and err.read()==b'' and output.channel.recv_exit_status()==0)
        for f in ('sink.jsonl','final.jsonl'):
            check(0 < channel.stat(folder+'/'+f).st_size < 1_000_000)
            channel.get(folder+'/'+f,str(out/f))
    index = {x.name:sha256(x.read_bytes()).hexdigest() for x in sorted(out.iterdir())}
    (out/'index.json').write_bytes(encode(index))
    print(sha256(encode(index)).hexdigest())
