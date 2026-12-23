"""Cross-check both independently transferred live references and the later readback."""
import json
import sys

from live import HERE, METHODS, CONDITIONS, STRESS, ALL, apply, decide
from launch import pins
sys.path.insert(0,str(HERE.parent))
from audit import audit, check, read, report


SEALS = {
    'observed': ('522ef950be6e4c17091e16bace7e211356c121299098b4deb4a225a8fe407a01',
                 'd82c490bac2ac280834a9e7e95e0c0b4476f0c97d835ef8f0907d237e92a2ded'),
    'observed_mtd': ('e8995a1ac21f4c35ddb88b08766200941780c9f9c70cdde4b35b1eca4f26163c',
                     '1b10e67ca5f97038a0b4f0b2eb7494176ff6314959b476342eb5639c4ae46612')
}


def attest(mode,frame,reference,orders,products):
    link = frame['live']
    ref = reference['private']
    submitted = dict(reference['direct'])
    incoming = dict(link['writes'])
    reservations = {tx:[x,y] for tx,x,y in link['grants']}
    check(len(ref)==len(set(ref.values()))==len(submitted)==len(reference['direct'])==4 and
          set(ref)==set(submitted.values()) and all(len(k)==14 for k in ref), 'original handles')
    check(len(reservations)==len(link['grants'])==2, 'reservations')
    count = 2 if mode=='no_handle' else 4
    check(len(incoming)==len(link['writes'])==count and incoming.keys()<=submitted.keys(), 'receipts')
    check(max(r['seen'] for r in reference['records']['descriptor']) <= link['seen'] <
          min(r['stamp'] for r in reference['records']['header']), 'kernel time')
    for row in frame['rows']:
        key = row['key']
        tx = key[3]
        grant = json.loads(orders[tx][0])
        cells = grant['cells']
        check(row['order']['seen'] <= link['armed'] < row['service']['started'], 'initial time')
        ids = reservations[tx]
        check({ref[x] for x in ids}==set(cells), 'paired live files')
        check((ref[ids[0]]!=grant['assigned'])==(mode in ('bad_grant','shared_grant')), 'initial handle')
        targets = set(row['service']['tickets'])
        check(len(targets & incoming.keys())==count//2, 'coverage')
        for ticket in targets:
            held = submitted[ticket]
            check(held in ids and products[ref[held]][0][:20]==ticket, 'object and bytes')
            if ticket in incoming:
                check(incoming[ticket] in ids and (incoming[ticket]!=held)==(mode=='bad_join'), 'worker link')


def load(node):
    sessions,tables = read(node,base=HERE,seals=SEALS,sources_for_run=pins,modes=ALL)
    rows = audit(sessions,tables,observer=decide,consumer=apply,
                 projection=lambda m:'wrong_order' if m=='shared_grant' else m)
    for spec,msgs,refs,_ in sessions:
        for msg,ref in zip(msgs,refs):
            attest(spec[2],msg['frame'],ref,tables[0],tables[2])
    return rows


def summary(rows):
    return {name:report([r for r in rows if r['mode'] in modes], METHODS)
            for name,modes in [('repeat',CONDITIONS),('stress',STRESS),('full',ALL)]}


if __name__ == '__main__':
    for node in SEALS:
        data = summary(load(node))
        for group, result in data.items():
            print(node,group,json.dumps(result['timing']))
            for rule in METHODS:
                print(node,group,rule,json.dumps(result[rule],sort_keys=True))
