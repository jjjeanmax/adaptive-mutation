"""Own check: do integer-ns window bounds survive the float conversion used in blind_windows.symbols and SequenceStream.cut?"""
CUT = 200_000_000
bad_hi = bad_lo = bad_step = 0
first_hi = first_lo = first_step = None
N = 10_000_000
for k in range(1, N + 1):
    end = k * .2
    prev = (k - 1) * .2
    if abs(end - prev - .2) > 1e-8:
        bad_step += 1; first_step = first_step or k
    hi = (k * CUT - 1) / 1e9
    if not hi < end:
        bad_hi += 1; first_hi = first_hi or k
    lo = ((k - 1) * CUT + 1) / 1e9
    if not prev <= lo:
        bad_lo += 1; first_lo = first_lo or k
print(dict(windows=N, step_fail=bad_step, first_step=first_step, last_ns_fail=bad_hi, first_hi=first_hi,
           first_ns_after_cut_fail=bad_lo, first_lo=first_lo))
