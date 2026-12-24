"""Check granularity using two published sets of windows. Print only totals.

Requires duckdb. Read temporary Parquet copies after verifying their published
checksums. All user identifiers stay inside the local aggregate query.
"""
from hashlib import md5
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen


SOURCES = {'desktop': 'c55ef9d902973ab50b21399f5e50fabe',
           'smartphone': 'a20c8f65d4752d2efa45398dbb4e3a65'}


def audit(device):
    import duckdb
    filename = f'Phishing_{device}.parquet'
    url = f'https://zenodo.org/records/13787591/files/{filename}?download=1'
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / filename
        with urlopen(url, timeout=100) as response:
            data = response.read(40_000_001)
        if md5(data, usedforsecurity=False).hexdigest() != SOURCES[device]:
            raise ValueError('published file changed')
        path.write_bytes(data)
        with duckdb.connect(':memory:', config={'autoinstall_known_extensions': 'false',
                                                'autoload_known_extensions': 'false'}) as conn:
            conn.execute('CREATE TABLE windows AS SELECT user_id, "timestamp" AS at_time, '
                         'label FROM read_parquet(?)', [str(path)])
            result = conn.execute('''
                SELECT count(*) AS observations, count(DISTINCT user_id) AS users,
                       count(*) - count(DISTINCT (user_id, at_time)) AS excess_rows,
                       count(*) FILTER (WHERE label = 1) AS positive_rows,
                       count(*) FILTER (WHERE user_id IS NULL OR at_time IS NULL OR
                         label IS NULL OR label NOT IN (0,1)) AS invalid_rows,
                       (SELECT count(*) FROM (SELECT user_id FROM windows
                          GROUP BY user_id HAVING min(label) != max(label))) AS mixed_users
                FROM windows''')
            return dict(zip([col[0] for col in result.description], result.fetchone()))


if __name__ == '__main__':
    print(json.dumps({dev: audit(dev) for dev in SOURCES}, sort_keys=True, indent=2))
