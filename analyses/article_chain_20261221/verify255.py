"""Independent aggregate check of PLAN255 §3 using in-memory SQLite."""
import argparse
import csv
import io
import json
import sqlite3
from contextlib import closing
from pathlib import Path

if __package__:
    from .rights import ledger
else:
    from rights import ledger


def valid_events(rows):
    if next(rows, None) != ledger.HEADER:
        raise ValueError('invalid history columns')
    for row in rows:
        if len(row) != 5 or row[0] not in ledger.ACTIONS:
            raise ValueError('unexpected history record')
        action, target, login, requested, authorized = row
        start, stamp = ledger.second(requested), ledger.second(authorized)
        if (login.strip() and target.strip() and start is not None
                and stamp is not None and start <= stamp):
            yield target, login, stamp, ledger.ACTIONS[action]


COUNTS = """
WITH changes AS (
    SELECT target, login, stamp, state,
           lag(state, 1, 0) OVER (
               PARTITION BY target, login ORDER BY stamp
           ) AS prior
    FROM events
), pool AS (
    -- RANGE includes every simultaneous update. Remove newcomers from
    -- the post-second population but retain repeated grants (1 -> 1).
    SELECT *,
           sum((state = 1) - (prior = 1)) OVER (
               PARTITION BY target ORDER BY stamp
               RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
           ) - sum(state = 1 AND prior <> 1) OVER (
               PARTITION BY target, stamp
           ) AS retained
    FROM changes
), revocations AS (
    -- The revoked login itself cannot belong to the retained population.
    SELECT target, login, stamp, retained
    FROM pool WHERE prior = 1 AND state = 2
), selected AS (
    SELECT target, login, min(stamp) AS first_eligible
    FROM revocations WHERE retained > 0 GROUP BY target, login
)
SELECT (SELECT count(*) FROM revocations) AS transitions,
       (SELECT count(*) FROM revocations WHERE retained > 0) AS with_neighbor,
       count(*) AS selected_pairs, count(DISTINCT target) AS selected_targets
FROM selected
"""


def summarize(rows):
    with closing(sqlite3.connect(':memory:')) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA temp_store = MEMORY')
        db.execute("""CREATE TABLE events (
            target TEXT, login TEXT, stamp INTEGER, state INTEGER,
            PRIMARY KEY (target, login, stamp)
        ) WITHOUT ROWID""")
        db.executemany("""INSERT INTO events VALUES (?, ?, ?, ?)
            ON CONFLICT(target, login, stamp)
            DO UPDATE SET state = events.state | excluded.state""", valid_events(rows))
        return dict(db.execute(COUNTS).fetchone())


def verify(path):
    with io.TextIOWrapper(io.BytesIO(ledger.history(path)),
                          encoding='utf-8-sig', newline='') as source:
        return summarize(csv.reader(source, strict=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    print(json.dumps(verify(parser.parse_args().archive), sort_keys=True))
