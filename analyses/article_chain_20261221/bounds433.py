"""Post-hoc upper bounds from the saved reliability bins. No raw cases."""
from fractions import Fraction
from pathlib import Path
import json


def bound(cells, budget):
    # For threshold in bin i, at most all TP in i and above, at least
    # all non-TP above i. Include the option of predicting no threat.
    corners = [(0, 0)]
    tp = other = 0
    for n, _, positives in reversed(cells):
        tp += positives
        corners.append((other, tp))
        other += n-positives
    fixed = max(h for f,h in corners if f <= budget)
    slopes = {Fraction(0)} | {
        Fraction(h-k, f-g) for f,h in corners for g,k in corners
        if f>g and h>=k}
    upper, mult = min((max(h+s*(budget-f) for f,h in corners), s) for s in slopes)
    if not (fixed <= upper <= tp and
            all(h <= upper+mult*(f-budget) for f,h in corners)):
        raise ValueError('bad certificate')
    return fixed, upper, mult


def main():
    result = json.loads(Path(__file__).with_name('results433.json').read_bytes())['held']
    tp,bp,fp = result['grades']
    budget = bp//20 + fp//20
    needed = (4*tp+4)//5
    mean_budget = Fraction(bp+fp,20)
    print('allowed',budget,'expected',mean_budget,'needed',needed)
    for name,row in result['scores'].items():
        cells = row['tp_calibration']
        if (len(cells)!=10 or sum(c[2] for c in cells)!=tp or
                sum(c[0] for c in cells)!=tp+bp+fp):
            raise ValueError('incomplete bins')
        fixed,_,_ = bound(cells,budget)
        _,upper,slope = bound(cells,mean_budget)
        if upper >= needed:
            raise ValueError('can no longer exclude a monotone rule')
        print(name, fixed, upper, float(upper), slope)


if __name__ == '__main__':
    main()
