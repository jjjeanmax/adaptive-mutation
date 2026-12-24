"""Rebuild both new streams and compare scores with the sealed measurements."""
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score105 as study
from score105 import bench, read, require, stats, sha
from verify104 import recalculate


def verify(root,mode,workers):
    require(mode in bench.CONDITIONS, 'condition')
    trace = read(mode+'105_trace')
    digest = sha(bench.HERE/(mode+'105_trace.json'))
    require(digest == read(mode+'105_result')['trace'] and trace['mode'] == mode
            and trace['files'] == {k:sha(bench.HERE/k) for k in bench.FILES}, 'files')
    tasks = []
    for (r,observations,counts),(uid,saved,packet_digest,expected,_) in zip(bench.streams(stats.data(root),mode),
                                                 trace['runs'],strict=True):
        require(uid==r['run_id'] and counts==saved, 'order or losses')
        packets = sha256()
        for _,batch in bench.slices(observations,bench.DENSE):
            packets.update(bench.pack(batch))
        require(packets.hexdigest()==packet_digest, 'batch commitment')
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
    stats.write('verify105_result',result,flags)
