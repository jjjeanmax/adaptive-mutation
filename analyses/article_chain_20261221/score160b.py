"""Score service-boundary hypotheses only after verifying the previous tape."""
from pathlib import Path
import sys
import capture160b as f
from capture160b import read, digest, save, HERE, check, NAMES
import score160 as first

PIN = '7615d80200f6d170c4c05fb72fcf5621c74127e5a8d2c6369a796111a7ccbcd8'


def score(folder, root):
    check(digest(HERE/'sealed160b.json')==PIN)
    tape = read('sealed160b')
    check(tape['base']==first.PIN and tuple(tape['names'])==NAMES and
          tape['model']==digest(HERE/'model160b.json') and read('model160b')['pins']==f.pins())
    prior = read('score160')
    check(prior['seal']==first.PIN)
    result = first.evaluate(folder,root,tape['entries'],NAMES)
    result['external'] = first.external(tape['external'],NAMES)
    for source in ('r08b','order','test','r06'):
        check(result['results'][source+'/previous']==prior['results'][source+'/guarded'])
    for kind in ('pairs','transitions','first_registration_ns'):
        check(result[kind]['previous']==prior[kind]['guarded'])
    for k,data in result['external'].items():
        check(data['previous']==prior['external'][k]['guarded'])
    for tag in ('previous','159b_clean'):
        result['comparisons']['versus_'+tag] = first.compare(
            result['results']['r08b/'+tag],result['results']['r08b/joint'],
            result['pairs'][tag],result['pairs']['joint'])
    return dict(result, seal=PIN)


if __name__ == '__main__':
    save('score160b',score(*map(Path,sys.argv[1:3])),sys.argv[3:])
