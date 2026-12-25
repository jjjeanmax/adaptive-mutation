"""Join the two locked tables with conditional exercise references."""
from pathlib import Path
import sys
import capture161 as r
from capture161 import prior,read,save,digest,HERE,check
from capture161t import SEAL
from score160 import evaluate,external,compare


def score(folder,root):
    check(digest(HERE/'sealed161.json')==SEAL)
    tape = read('sealed161')
    check(tape['base']==prior.PIN and tuple(tape['names'])==r.NAMES and
          tape['model']==digest(HERE/'model161.json') and read('model161')['pins']==r.pins())
    earlier = read('score160b')
    check(earlier['seal']==prior.PIN)
    result = evaluate(folder,root,tape['entries'],r.NAMES)
    result['external'] = external(tape['external'],r.NAMES)
    for source in ('r08b','order','test','r06'):
        check(result['results'][source+'/joint']==earlier['results'][source+'/joint'])
    for k in ('pairs','transitions','first_registration_ns'):
        check(result[k]['joint']==earlier[k]['joint'])
    for k,items in result['external'].items():
        check(items['joint']==earlier['external'][k]['joint'])
    result['comparisons']['joint'] = compare(result['results']['r08b/joint'],
                                            result['results']['r08b/repeat'],
                                            result['pairs']['joint'],result['pairs']['repeat'])
    return dict(result,seal=SEAL)


if __name__=='__main__':
    save('score161',score(*map(Path,sys.argv[1:3])),sys.argv[3:])
