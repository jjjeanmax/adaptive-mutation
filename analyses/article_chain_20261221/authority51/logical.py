"""Audit-safe logical exports of the synthetic SQLite records.

The original index authenticates local byte copies. Public rows bind their
table, insertion order, types and values. Rebuilding does not claim that a
new SQLite file has the same physical layout. No SQL is read from the data.
"""
from contextlib import contextmanager, closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import re
import sqlite3

SCHEMA = {
    'current.sqlite': {'current': 'tx doc revoked'},
    'observed.sqlite': {'observed': 'tx part scope ref path product',
                        'balances': 'tx part account opening closing'},
    'orders.sqlite': {'mandate': 'tx part doc', 'withdrawal': 'tx part at'},
    'use.sqlite': {'supply': 'tx part ref scope path payload probed visible',
                   'postings': 'tx part account opening closing', 'balance': 'tx account units'},
}
JSON_FIELDS = {'doc','payload','scope','product'}
IDS = {'tx','ref','path','account'}


def check(condition):
    if not condition:
        raise ValueError('inconsistent logical export')


def wire(item):
    return (json.dumps(item,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def rows(path):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
        tables = SCHEMA[path.name]
        check(set(tables) == {n for n, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")})
        for name,fields in tables.items():
            columns = fields.split()
            check([x[1] for x in db.execute('PRAGMA table_info('+name+')')] == columns)
            for record in db.execute('SELECT rowid,* FROM '+name+' ORDER BY rowid'):
                item = dict(table=name,rowid=record[0])
                for col,v in zip(columns,record[1:],strict=True):
                    if col in JSON_FIELDS:
                        check(type(v) is bytes and wire(json.loads(v))==v)
                        v = json.loads(v)
                    elif col in IDS:
                        check(type(v) is str and re.fullmatch('[a-f0-9]{18}',v))
                    else:
                        check(type(v) is int)
                    item[col] = v
                yield wire(item)


def export(source, dest):
    index = json.loads((source/'index.json').read_bytes())
    for name in SCHEMA:
        db = source/name
        check(sha256(db.read_bytes()).hexdigest()==index[name])
        with (dest/(name+'.jsonl')).open('xb') as f:
            f.writelines(rows(db))


def restore(file, dbpath):
    schema = SCHEMA[dbpath.name]
    with closing(sqlite3.connect(dbpath)) as conn, conn:
        for name,fields in schema.items():
            conn.execute('CREATE TABLE '+name+'('+','.join(fields.split())+')')
        with file.open('rb') as f:
            for line in f:
                item = json.loads(line)
                name = item.pop('table')
                columns = ['rowid']+schema[name].split()
                check(set(item)==set(columns))
                values = [wire(item[k]) if k in JSON_FIELDS else item[k] for k in columns]
                conn.execute('INSERT INTO '+name+'(rowid,'+','.join(columns[1:])+') VALUES('+
                             ','.join('?'*len(values))+')',values)
    check(b''.join(rows(dbpath))==file.read_bytes())


@contextmanager
def local(folder):
    folder = Path(folder)
    if not (folder/'current.sqlite.jsonl').is_file():
        yield folder
        return
    with TemporaryDirectory() as temp:
        dest = Path(temp)
        for name in SCHEMA:
            restore(folder/(name+'.jsonl'),dest/name)
        yield dest
