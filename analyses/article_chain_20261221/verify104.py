"""Rebuild both new streams and compare scores with the sealed measurements."""
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score104 as study
from score104 import bench, read, require, stats, sha
from measure98 import setup, code, threadpool_limits
from phase_volume import classify
from live96 import aligned


def recalculate(group):
    # The numerical path only sees observation batches. No reference labels.
    with threadpool_limits(limits=1):
        state,models,onset = setup()
        digest = sha256()
        n = 0
        for seq, (observations,expected) in enumerate(group):
            key = ('local',str(seq))
            for (end,events),row in zip(bench.slices(observations,bench.DENSE),expected,strict=True):
                digest.update(bench.pack(events))
                status,y,z,pair,parts = state.cut(key,end,aligned(events),bench.SOURCES)
                head = classify(models,status,y,z,parts,end,constant=True)
                first = code(head.possible)
                second = code(onset.score(pair)[0])
                scores = [round(x*1000000) for x in head.probabilities[4:]] or [0,-1]
                require([first,second,*scores] == row[2:], 'saved scores differ')
                n += 1
            state.close(key)
        return n,digest.hexdigest()


def verify(root,mode,workers):
    require(mode in bench.CONDITIONS, 'condition')
    trace = read(mode+'104_trace')
    digest = sha(bench.HERE/(mode+'104_trace.json'))
    require(digest == read(mode+'104_result')['trace'] and trace['mode'] == mode
            and trace['files'] == {k:sha(bench.HERE/k) for k in bench.FILES}, 'files')
    tasks = []
    for (r,observations),(uid,expected,_) in zip(bench.streams(stats.data(root),mode),
                                                 trace['runs'],strict=True):
        require(uid==r['run_id'], 'order')
        tasks.append((observations,expected))
    require(len(tasks)==252, 'stream coverage')
    groups = [tasks[i:i+12] for i in range(0,len(tasks),12)]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        checks = list(pool.map(recalculate,groups))
    n = sum(count for count,_ in checks)
    require(n == 120204, 'unverified scores')
    return dict(trace=digest, streams=len(tasks), ticks=n,
                reconstructed_batches_sha256=sha256(bench.pack(checks)).hexdigest())


if __name__ == '__main__':
    folder,workers,*flags=sys.argv[1:]
    result = {}
    for mode in bench.CONDITIONS:
        result[mode] = verify(Path(folder),mode,int(workers))
        print(mode,result[mode]['ticks'],flush=True)
    stats.write('verify104_result',result,flags)
