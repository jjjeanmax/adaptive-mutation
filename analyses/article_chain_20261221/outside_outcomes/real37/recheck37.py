"""Optional public read-only verification of the pinned five receipts and six blocks.

Does not submit transactions. Only receipt and block metadata and event projections
are compared. Never writes fetched data. Run only on explicit request, outside CI.
"""
from hashlib import sha256
import json
import sys
import urllib.request

from verify37 import read, require, verify


SOURCES = ('https://base.gateway.tenderly.co', 'https://base-public.nodies.app')


def query(endpoint, method, *params):
    require(endpoint in SOURCES and method in
            ('eth_chainId','eth_getLogs','eth_getTransactionReceipt','eth_getBlockByNumber'),
            'read-only scope')
    body = dict(jsonrpc='2.0', id=1, method=method, params=params)
    request = urllib.request.Request(endpoint, data=json.dumps(body).encode(), headers={
        'Content-Type':'application/json', 'User-Agent':'Lab02ReadOnlyReceiptResearch/1.0'})
    with urllib.request.urlopen(request, timeout=30) as reply:
        raw = reply.read(8_000_001)
    require(len(raw)<=8_000_000, 'response size')
    parsed = json.loads(raw)
    require(parsed.get('id')==1 and parsed.get('result') is not None, 'incomplete RPC response')
    return parsed['result']


def integer(x):
    return int(x,16)


def primary(endpoint):
    meta, rows = read()
    verify(meta, rows)
    def rpc(method,*params):
        return query(endpoint, method, *params)
    require(integer(rpc('eth_chainId')) == meta['network'], 'chain')
    headers = {}
    for n,h,t,_ in meta['blocks']:
        b = rpc('eth_getBlockByNumber',hex(n),False)
        require(integer(b['number'])==n and b['hash']==h and integer(b['timestamp'])==t, 'block')
        if n-1 in headers:
            require(headers[n-1]['hash']==b['parentHash'], 'adjacent blocks')
        headers[n] = b

    def identity(e):
        n,k,i = (integer(e[f]) for f in ('blockNumber','transactionIndex','logIndex'))
        b = headers[n]
        require(e['removed'] is False and e['blockHash']==b['hash'] and
                e['transactionHash']==b['transactions'][k] and e['topics'][0]==meta['f_topic'], 'event')
        return (n,i,b['hash'],e['transactionHash'],k,e['address'],e['topics'],e['data'])

    first,last = meta['window']
    events = rpc('eth_getLogs',dict(fromBlock=hex(first),toBlock=hex(last),topics=[meta['f_topic']]))
    keys = sorted(identity(e) for e in events)
    digest = sha256(json.dumps(keys,separators=(',',':')).encode()).hexdigest()
    require(digest==meta['raw_digest'], 'event selection')
    by_position = {(n,j):entry for entry in keys for n,j in [entry[:2]]}
    require(len(by_position)==len(keys), 'unique log index')
    for n,_,_,count in meta['blocks']:
        if count is not None:
            require(sum(r[0]==n for r in keys)==count,'block count')
    addresses, quantities = {}, {}
    def code(values,x):
        return 0 if not x else values.setdefault(x,len(values)+1)

    def address(x):
        require(len(x) in (42,66) and integer(x)<2**160, 'address format')
        return code(addresses,integer(x))

    def event(key):
        n,i,_,_,k,c,topics,value = key
        require(len(topics)==3 and len(value)==66, 'event schema')
        return [n,k,i,address(topics[1]),code(quantities,integer(value)),address(c),address(topics[2])]

    require([event(k) for k in keys if len(k[6])==3 and len(k[7])==66]==rows, 'window')
    for sample in meta['cases']:
        h = sample['ref']
        receipt = rpc('eth_getTransactionReceipt', h)
        require(receipt['status']=='0x1' and receipt['transactionHash']==h,'receipt')
        e, = [e for e in receipt['logs'] if integer(e['logIndex'])==sample['record'][2]]
        key = identity(e)
        require(e['transactionHash']==h and e['blockHash']==receipt['blockHash'] and
                e['transactionIndex']==receipt['transactionIndex'], 'transaction')
        if first<=key[0]<=last:
            require(key==by_position[key[:2]], 'receipt/window')
        require(sample['sender']==address(receipt['from']) and sample['record']==event(key), 'case')
    # Public issuer identifier, not an individual account.
    require(address('0x833589fcd6edb6e08f4c7c32d4f71b54bda02913')==meta['official'], 'issuer')
    return dict(blocks=len(headers),receipts=len(meta['cases']),logs=len(keys),digest=digest)


if __name__ == '__main__':
    require(sys.argv[1:]==['--public-read-only'], 'use --public-read-only')
    for endpoint in SOURCES:
        print(endpoint,primary(endpoint),flush=True)
