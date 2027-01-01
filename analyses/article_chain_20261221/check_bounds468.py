"""Independent joint relaxation for both q0 and q5 (requires SciPy)."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import numpy as np
from scipy.optimize import linprog
from bounds468 import histories, ceiling, critical, F, require


def joint(groups):
    # x_i and y_i are the masses assigned to q0 and q5 in cell i.
    # Their sum can be below one (both phases possible).
    z = np.asarray(groups, dtype=float)
    a, b = (z/z.sum(axis=0)).T
    n = len(a)
    A = np.zeros((n+4,2*n+1))
    A[:n,:n] = A[:n,n:2*n] = np.eye(n)
    A[n,:n], A[n+1,n:2*n] = b,a
    A[n+2,:n], A[n+3,n:2*n] = -a,-b
    A[-2:,-1] = 1
    solution = linprog(np.r_[np.zeros(2*n), -1.], A_ub=A,
                       b_ub=np.r_[np.ones(n), .05,.05,0.,0.],
                       bounds=(0,1), method='highs',options={'primal_feasibility_tolerance':1e-9})
    require(solution.success and max(solution.ineqlin.residual * -1)<1e-8)
    return -solution.fun


def noisy(c, e):
    # Independently enumerate phase, profile length and absent/negative/positive signal.
    likelihoods = []
    for long in (0,1):
        for label in (-1,0,1):
            row = []
            for target in (0,1):
                chance = .625 if target==long else .375
                signal = 1-c if label<0 else c*(1-e if target==label else e)
                row.append(chance*signal)
            likelihoods.append(row)
    return joint(likelihoods)


def main():
    for name,rows in histories().items():
        value = joint(rows)
        maxima = [float(ceiling(rows,j))/sum(v[j] for v in rows) for j in (0,1)]
        require(value<=min(maxima)+1e-8)
        print(name,round(100*value,4))
    require(abs(noisy(43/60,0)-.8)<1e-8)
    for pct in range(70,101):
        limit = critical(F(pct,100))
        if limit is None:
            require(noisy(pct/100,0)<.8)
        else:
            require(noisy(pct/100,limit/10000)>=.8-1e-9)
            require(noisy(pct/100,(limit+1)/10000)<.8-1e-9)
    for errors in range(8):
        low,high = 0,10001
        while low<high:
            mid = (low+high)//2
            if noisy(mid/10000,errors/100)>=.8-1e-9:
                high = mid
            else:
                low = mid+1
        print(errors,low if low<=10000 else 'unattainable')


if __name__ == '__main__':
    main()
