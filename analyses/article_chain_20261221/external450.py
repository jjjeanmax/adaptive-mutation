"""External 450. Audit manually encoded public facts, without personal identifiers.

Numbers in comments refer to [2018] SGHC 4. Calendar days only. No raw logs.
"""
from datetime import date
from itertools import product
import json
from pathlib import Path
import sys


def require(cond):
    if not cond:
        raise ValueError("inconsistent public case counts")


def timeline():
    # Sections 14-15. Reconstructed recipient aliases. Prior withdrawals are
    # not a complete log of attempts. F denotes fax and/or mail, not exact mode.
    prior = [
        ("20120502", "a", "C"), ("20120628", "b", "F"),
        ("20121123", "b", "F"), ("20121226", "b", "F"),
        ("20130130", "b", "C"), ("20130130", "c", "P"),
        ("20130201", "self", "C"), ("20130202", "cash", "P"),
        ("20130318", "a", "F"), ("20130516", "d", "F"),
        ("20130606", "self", "W"), ("20130606", "e", "W")]
    # Sections 16, 19, 22, 25-28, 60. First day is issue, second execution.
    # Last record is known to be genuine, recipient unspecified.
    later = [(17,18,"f"), (20,20,"g"), (24,24,"g"), (24,24,"g"),
             (26,None,"g"), (26,None,"g"), (27,None,None)]
    return [(date.fromisoformat(d),date.fromisoformat(d),x,ch,True)
            for d,x,ch in prior] + [
        (date(2013,6,d),date(2013,6,s) if s else None,x,
         "F" if x else "W", x is None) for d,s,x in later]


def replay(rows, same_channel=False, lost=()):
    # Policy input: dates and aliases of earlier executions. At scoring time
    # the current channel is known. Current execution and owner are hidden.
    guesses = []
    for day,_,alias,ch,_ in rows:
        if ch != "F":
            continue
        seen = any(end and end < day and old == alias and end not in lost
                   and (not same_channel or channel == ch)
                   for _,end,old,channel,_ in rows)
        guesses.append(seen)
    labels = [ok for _,_,_,ch,ok in rows if ch == "F"]
    executed = [bool(end) for _,end,_,ch,_ in rows if ch == "F"]
    require(labels == [True]*5+[False]*6)
    return dict(control_repeats=sum(guesses[:5]), disputed_repeats=sum(guesses[5:]),
                executed_disputed_repeats=sum(x and y for x,y in
                                              zip(guesses[5:],executed[5:],strict=True)))


def evaluate():
    rows = timeline()
    groups = {}
    for same in (False,True):
        for omit20,omit24 in product((False,True),repeat=2):
            lost = [date(2013,6,d) for omit,d in ((omit20,20),(omit24,24)) if omit]
            k = ("same" if same else "any") + "_loss_" + str(int(omit20))+str(int(omit24))
            g = replay(rows,same,lost)
            require(g==replay(list(reversed(rows[:12]))+list(reversed(rows[12:])),same,lost))
            require(g["control_repeats"]==3-int(same))
            require(g["disputed_repeats"]==(4 if not omit20 else 2 if not omit24 else 0))
            require(g["executed_disputed_repeats"]==2*int(not omit20))
            groups[k] = g
    # Maximum one-answer accuracy using only the channel group F and repeat bit.
    for g in groups.values():
        u,v = g["control_repeats"],g["disputed_repeats"]
        g["ceiling"] = max(u,v)+max(5-u,6-v)
        g["possible_control_and_disputed_matches"] = min(u,v)+min(5-u,6-v)
        require(g["ceiling"] + g["possible_control_and_disputed_matches"] == 11)
    detection = date(2013,7,2)  # para 29, customer report date
    lags = [(detection-end).days for _,end,_,_,ok in rows if end and not ok]
    require(lags==[14,12,8,8])
    # Know only the group size, not identifiers, for three owner-authorised
    # orders with unstated purpose (para 78). Do not join into above sample.
    missing = dict(control=3, control_executed=1, disputed=4, disputed_executed=4)
    require(sum(end is None for _,end,_,_,ok in rows if not ok)==2)
    require(rows[-1][1] is None and rows[-1][-1])
    return dict(reference="2018_SGHC_4",controls=5,disputed=6,
                disputed_executed=4,report_day_gaps=lags,
                same_rejection=dict(control=1,disputed=2),history=groups,
                purpose_absent_separate=missing,validated_phase_intervals=0)


if __name__=="__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    p = Path(__file__).with_suffix(".json")
    result = evaluate()
    if sys.argv[1:] == ["--collect"]:
        with p.open("x",encoding="utf-8",newline="\n") as f:
            json.dump(result,f,sort_keys=True,indent=1)
            f.write("\n")
    require(result == json.loads(p.read_bytes()))
    print(result["history"]["any_loss_00"],result["history"]["same_loss_00"])
