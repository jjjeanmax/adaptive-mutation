"""Read public release indices. Never download package files."""
from datetime import datetime
from email.utils import parsedate_to_datetime
from concurrent.futures import ThreadPoolExecutor
from itertools import product
import json
import lzma
from pathlib import Path
import re
import sys
import time
from urllib.request import urlopen
from archive304 import UTC, HERE, require, iso, digest, write, selected, current, fetch, unpack
from repeat304 import samples, available

ROOT='https://snapshot.ubuntu.com/ubuntu/'
DAYS=('20240312T060000Z','20240331T000000Z','20240407T070000Z','20240401T080000Z','20240327T000000Z','20240405T060000Z')
DIST=('noble','noble-proposed')
SECTIONS=('main','universe')


def metadata(cache,day,dist,section):
    require(day in DAYS and dist in DIST and section in (*SECTIONS,None))
    root=ROOT+day+'/dists/'+dist+'/'
    suffix=section+'/binary-amd64/Packages.xz' if section else 'InRelease'
    name=cache/(day+'.'+dist+'.'+(section or 'InRelease'))
    if not name.exists():
        for attempt in range(3):
            try:
                with urlopen(root+suffix,timeout=45) as response:
                    require(response.geturl().startswith(ROOT))
                    raw=response.read(26000001)
                require(len(raw)<26000001)
                name.write_bytes(raw)
                break
            except OSError:
                if attempt==2:
                    raise
                time.sleep(2**attempt)
    return name.read_bytes()


def index(cache,spec):
    day,dist=spec
    signed=metadata(cache,day,dist,None)
    text=signed.decode('utf8')
    released=parsedate_to_datetime(re.search('^Date: (.+)$',text,re.M)[1])
    require(released<=datetime.strptime(day,'%Y%m%dT%H%M%SZ').replace(tzinfo=UTC))
    require(re.search('^Suite: (.+)$',text,re.M)[1]==dist)
    obj=dict(day=day,dist=dist,released=released.isoformat(),inrelease=digest(signed))
    for section in SECTIONS:
        raw = metadata(cache,day,dist,section)
        total=digest(raw)
        expected,size=re.findall(r'^ ([a-f0-9]{64})\s+(\d+) '+section+
                                 r'/binary-amd64/Packages\.xz$',text,re.M)[0]
        require(size==str(len(raw)) and total==expected,(spec,section,'checksum'))
        obj[section]=total
    return obj


def collect(cache):
    def one(spec):
        try:return index(cache,spec)
        except Exception as e:
            print(spec,type(e).__name__,str(e)[:106],flush=True)
    with ThreadPoolExecutor(3) as pool:
        return list(pool.map(one,product(DAYS,DIST)))


if __name__=='__main__':
    data=collect(Path(sys.argv[1]))
    print([x and x['released'] for x in data])
