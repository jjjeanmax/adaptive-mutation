"""Aggregate public SLURM intervals in memory. No local cache or raw export."""
import json
from pathlib import Path
from urllib.request import urlopen
from hashlib import md5, sha256
from io import BytesIO
from zipfile import ZipFile
import os
os.environ['POLARS_MAX_THREADS']='1'
import polars as pl
def read_jobs():
    with urlopen('https://zenodo.org/records/13625495/files/slurm_table_cleaned.zip?download=1',timeout=100) as f:
        blob=f.read(18000000)
    if md5(blob).hexdigest()!='d01a8d6f38a3ea9e039bfa7c39cbcec9':
        raise ValueError(('unexpected input',len(blob)))
    with ZipFile(BytesIO(blob)) as arc:
        files=[v for v in arc.infolist() if v.filename.lower().endswith('.parquet') and 1000<v.file_size<100000000]
        if not files or sum(x.file_size for x in files)>200000000:raise ValueError('size or format')
        return pl.concat(pl.read_parquet(BytesIO(arc.read(x))) for x in files),sha256(blob).hexdigest()


def scan(df):
    # Boundaries in the source are whole seconds, encoded as nanoseconds.
    if any(df[c].dtype.time_unit != 'ns' for c in ('start_date', 'end_date')):
        raise ValueError('expected nanosecond datetime columns')
    if not (df['start_date'] < df['end_date']).all() or any(
        df[c].null_count() for c in ('start_date', 'end_date', 'node')
    ):
        raise ValueError('expected nonempty intervals with node identifiers')
    import numpy as np
    stats = dict(rows=df.height, ids=df['id'].n_unique(),
                 nodes=df['node'].n_unique(),same_second=0,ambiguous=0,
                 prior_live=0,starts_inside=0,start_pairs=0,
                 ended_at_start=0,whole_window=0,beyond_grid=0,non_aligned=0)
    by_node = df.select('node',pl.col('start_date').cast(pl.Int64).alias('s'),
                        pl.col('end_date').cast(pl.Int64).alias('e')).partition_by('node')
    for part in by_node:
        start = np.sort(part['s'].to_numpy())
        end = np.sort(part['e'].to_numpy())
        before = np.searchsorted(start,start,side='left')
        through = np.searchsorted(start,start,side='right')
        closed = np.searchsorted(end,start,side='right')
        overlap = through-closed-1
        if not (overlap>=0).all():
            raise ValueError('bad interval')
        stats['same_second'] += int((through-before>1).sum())
        stats['prior_live'] += int((before>closed).sum())
        stats['ambiguous'] += int((overlap>0).sum())
        stats['start_pairs'] += int(overlap.sum())
        stats['ended_at_start'] += int((closed>np.searchsorted(end,start,side='left')).sum())
        s = part['s'].to_numpy()
        e = part['e'].to_numpy()
        other_starts = np.searchsorted(start,e,side='left')-np.searchsorted(start,s,side='right')
        stats['starts_inside'] += int((other_starts>0).sum())
        stats['whole_window'] += int((e-s<30_000_000_000).sum())
        stats['beyond_grid'] += int(((s+29_999_999_999)//30_000_000_000*30_000_000_000>=e).sum())
        stats['non_aligned'] += int(((s%1_000_000_000!=0)|(e%1_000_000_000!=0)).sum())
    return stats


def summarize(df,checksum):
    start,end=pl.col('start_date'),pl.col('end_date')
    single = df.filter(pl.col('numnodes')=='1')
    valid = single.filter(pl.col('node').str.contains('^r[0-9]+n[0-9]+$'))
    positive = valid.filter(end>start)
    unique = positive.filter(pl.col('id').is_unique())
    return dict(sha256=checksum,rows=df.height, ids=df['id'].n_unique(),
                cols=list(df.columns),one_node=single.height,recognized=valid.height,
                zero=valid.filter(end==start).height,reversed=valid.filter(end<start).height,
                positive=positive.height, earliest=str(positive['start_date'].min()),
                latest=str(positive['end_date'].max()),
                unique=scan(unique),
                completed=scan(unique.filter(pl.col('state')=='COMPLETED')),
                states=unique.group_by('state').len().sort('state').to_dicts())


if __name__=='__main__':
    report=summarize(*read_jobs())
    print(report,flush=True)
    file=Path(__file__).with_suffix('.json')
    if file.exists():
        if json.loads(file.read_text('utf8'))!=report:
            raise ValueError('changed results')
    else:
        with file.open('x',encoding='utf8',newline='\n') as out:
            json.dump(report,out,sort_keys=True,indent=2)
            out.write('\n')
