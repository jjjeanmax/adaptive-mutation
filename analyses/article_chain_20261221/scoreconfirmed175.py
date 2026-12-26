"""Audit pre-recorded one- and two-observation confirmation on the same calls."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import confirmation175 as k
from confirmation175 import NAMES, WIDTHS, c, check, hidden, save
from crossscore175 import outcome, report as compare

SEAL = '2c12c483bf32ab56835298c26dc03dc92c37f6e21f6a31d74f6a6dd04bd37735'


def shifted(shifts, i, labels, matched, scores, pairs):
    for width in WIDTHS:
        for offset in range(10*width):
            key = f'{width}/{offset}'
            trace = shifts.pop(f'{i}/{key}')
            masks = c.recover(trace, len(NAMES))
            lost = hidden(len(labels), width, offset)
            base, one, two = masks
            check(all(a == b or a == v and b == 2 for a, b, v in zip(two,one,base,strict=True)))
            for method, values in zip(NAMES, masks, strict=True):
                tag = key+'/'+method
                check(all(values[j]==63 for j in lost))
                outcome(labels,values,base,scores[tag])
                for q,l,r in matched:
                    check(labels[l]==0 and labels[r]==q)
                    old = base[l]==1 and base[r]==1<<q
                    hit = values[l]==1 and values[r]==1<<q
                    pairs[tag].update(n=1,right=int(hit),gain=int(hit and not old),
                                      loss=int(old and not hit))


def report(folder, root):
    scores = defaultdict(lambda:defaultdict(Counter))
    pairs = defaultdict(Counter)

    def visit(traces, i, labels, matched):
        shifted(traces, i, labels, matched, scores, pairs)

    result = compare(folder,root,runner=k,stem='confirmed175',seal=SEAL,parent=k.PARENT,on_run=visit)
    check(len(scores)==len(pairs)==60*len(NAMES))
    for tag, table in scores.items():
        check(table['all']['total']==6088 and pairs[tag]['n']==328 and pairs[tag]['loss']==0)
    result.update(shifts=scores,shift_pairs=pairs)
    return result


if __name__=='__main__':
    save('scoreconfirmed175',report(*map(Path,sys.argv[1:3])),sys.argv[3:])
