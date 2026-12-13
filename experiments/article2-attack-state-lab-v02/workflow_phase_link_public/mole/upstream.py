"""Read only the registered metadata columns of the pinned public MOLE release.

Observations are sorted (session key, simulated epoch microseconds, service, action,
multiplicity). Roster reads no labels. Open sessions() only after sealing predictions
on a holdout. The encoded session key is for joining, never a predictor.
"""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import gettempdir, TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, Request


MANIFEST = json.loads(Path(__file__).with_name('upstream_manifest.json').read_bytes())
BASE = 'https://huggingface.co/datasets/' + MANIFEST['repository'] + '/resolve/' + MANIFEST['revision'] + '/'
DEFAULT_CACHE = Path(gettempdir()) / 'lab02-mole-projections'
SQL = {
    'audit': '''SELECT task_id, epoch_us(CAST(ts AS TIMESTAMPTZ)) AS event_us, service, action,
                       count(*)::BIGINT AS multiplicity
                FROM metadata GROUP BY ALL''',
    'roster': 'SELECT task_id FROM metadata',
    'modes': 'SELECT task_id, session_mode FROM metadata',
}
ORDER = {'audit': 'task_id, event_us, service, action', 'roster': 'task_id', 'modes': 'task_id'}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def verify_identity(source):
    """Compare publisher-provided LFS SHA-256, size and Git commit before the projected range read."""
    req = Request(BASE + source['path'], method='HEAD', headers={'User-Agent': 'mole-metadata-review'})
    try:
        reply = build_opener(NoRedirect).open(req, timeout=30)
    except HTTPError as exc:
        if exc.code not in (301, 302, 303, 307, 308):
            raise
        reply = exc
    with reply:
        headers = reply.headers
        if (headers.get('X-Repo-Commit') != MANIFEST['revision']
                or headers.get('X-Linked-ETag', '').strip('"') != source['sha256']
                or headers.get('X-Linked-Size') != str(source['bytes'])):
            raise ValueError(f"source metadata differs from release manifest: {source['path']}")


def digest(path):
    with path.open('rb') as f:
        h = sha256()
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def _source(split, view):
    try:
        return MANIFEST['files'][split]['audit' if view == 'audit' else 'transcripts']
    except KeyError:
        raise ValueError(f'unknown corpus: {split}') from None


def _project(con, split, view, cache):
    sources = _source(split, view)
    key = sha256(json.dumps([MANIFEST['revision'], sources, SQL[view]], sort_keys=True).encode()).hexdigest()
    directory = Path(cache) / key
    directory.parent.mkdir(parents=True, exist_ok=True)
    file = directory / 'metadata.parquet'
    if not directory.is_dir():
        for source in sources:
            verify_identity(source)
        with TemporaryDirectory(dir=directory.parent) as temp:
            built = Path(temp) / 'projection'
            built.mkdir()
            out = built / file.name
            con.read_parquet([BASE + source['path'] for source in sources]).create_view('metadata', replace=True)
            con.sql(SQL[view]).write_parquet(str(out), compression='zstd')
            (built / 'sha256').write_text(digest(out), encoding='ascii')
            try:
                built.rename(directory)
            except OSError:
                if not directory.is_dir():
                    raise
    if digest(file) != (directory / 'sha256').read_text(encoding='ascii'):
        raise ValueError(f'local {view} projection checksum mismatch for {split}')
    return file


def _rows(split, view, cache):
    import duckdb  # Version 1.5.3 verified. Never read free text or the messages list.

    with duckdb.connect() as con:
        con.execute("SET TimeZone='UTC'")
        src = _project(con, split, view, cache)
        con.read_parquet(str(src)).create_view('projected')
        result = con.execute('SELECT * FROM projected ORDER BY ' + ORDER[view])
        previous = None
        while batch := result.fetchmany(8192):
            for row in batch:
                if any(value is None for value in row):
                    raise ValueError(f'undefined projected field in {split}, view {view}')
                if view != 'audit' and row[0] == previous:
                    raise ValueError(f'duplicate session key in {split} transcript roster')
                previous = row[0]
                yield row


def observations(split, cache=DEFAULT_CACHE):
    """One row per session, simulated timestamp, service and operation with positive multiplicity."""
    yield from _rows(split, 'audit', cache)


def roster(split, cache=DEFAULT_CACHE):
    """Enroll every transcript session, including zero-observation sessions, without reading its mode."""
    for (task_id,) in _rows(split, 'roster', cache):
        yield task_id


def sessions(split, cache=DEFAULT_CACHE):
    """Independent file projection of assigned session modes for scoring after prediction freeze."""
    yield from _rows(split, 'modes', cache)
