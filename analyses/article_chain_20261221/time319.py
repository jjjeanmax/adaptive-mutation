"""Cross-check published timestamp granularity without accessing verdict columns."""
import json
from pathlib import Path
import sys
import duckdb

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture217b as ref


def check_times(paths):
    con = duckdb.connect(config={'threads': 4, 'memory_limit': '750MB'})
    report = {}
    for path, part in zip(paths, ('test', 'train'), strict=True):
        ref.pin(path, part)
        result = con.execute("""
            WITH r AS (
                 SELECT CAST("Timestamp" AS TIMESTAMPTZ) AS t
                 FROM read_csv(?, header=true, all_varchar=true, sample_size=1024)
            )
            SELECT count(*), count(t), count(*) FILTER(WHERE epoch_us(t) % 1000000 <> 0),
                   count(DISTINCT t) FROM r
        """, [str(path)]).fetchone()
        n, valid, partial, unique = result
        ref.check(n == valid == (4147992 if part == 'test' else 9516837), 'coverage')
        report[part] = dict(rows=n, fractional_second=partial, distinct_times=unique)
        ref.pin(path, part)
        print(part, report[part], flush=True)
    file = HERE/'time319.json'
    if file.exists():
        ref.check(json.loads(file.read_bytes()) == report, 'time mismatch')
    else:
        with file.open('x', encoding='utf8', newline='\n') as f:
            print(json.dumps(report, indent=2, sort_keys=True), file=f)


if __name__ == '__main__':
    check_times(list(map(Path, sys.argv[1:])))
