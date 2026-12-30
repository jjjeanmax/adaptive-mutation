"""Evaluate strictly prior session hypotheses. No phase labels are assigned."""
from collections import Counter, defaultdict
from itertools import groupby

from capture375 import SPLIT, CLOSE, VIEWS, check


def score(events,estimates):
    by=defaultdict(Counter)
    identities=defaultdict(set)
    crossings=Counter()
    seen={};closed={};channels={}
    followed=set()
    scored=0
    for stamp,group in groupby(zip(events,estimates,strict=True),key=lambda p:p[0][0]):
        bucket=list(group)
        new={(u,k) for (_,u,k,a,other,_,_),_ in bucket if a=="log_in" and not other}
        end={(u,k) for (_,u,k,a,other,_,_),_ in bucket if a in CLOSE and not other}
        loggers={u for u,k in new}
        actors=Counter(e[1] for e,_ in bucket)
        for (_,actor,session,verb,other,_,channel),answers in bucket:
            key=actor,session
            first=answers[0]
            category="early" if stamp<SPLIT else "late"
            crossings["observations"]+=1
            if actors[actor]>1:
                crossings["same_actor_second"]+=1
            if key in closed:
                crossings["after_end"]+=1
                crossings["after_end_"+verb]+=1
                if stamp-closed[key]==1:
                    crossings["after_end_next_second"]+=1
            if verb=="log_in":
                crossings["logins"]+=1
                if first.candidates:
                    crossings["login_prior_active"]+=1
                    if first.candidates>int(key in seen):
                        crossings["login_prior_different"]+=1
                if key in seen:
                    crossings["repeat_same"]+=1
                continue
            scored+=1
            tags=["all",category]
            if actor in loggers:
                crossings["concurrent_login_actor"]+=1
                tags.append("same_second")
            if key in new:
                crossings["concurrent_login_id"]+=1
            if key in seen:
                tags.append("available")
                crossings["visible_open"]+=1
                if channel not in channels[key]:
                    tags.append("across_channel")
                    crossings["different_channel"]+=1
            else:
                tags.append("unavailable")
            if verb in CLOSE and not other:
                tags.append("exit")
            else:
                tags.append("other")
                if verb=="close_session" and other:
                    crossings["targeted_close"]+=1
            if verb=="flag_session_mismatch":
                tags.append("context_warning")
            if first.candidates>1:
                tags.extend(("multiple",category+"_multiple"))
            for view,entry in zip(VIEWS,answers,strict=True):
                for tag in tags:
                    name=view+"/"+tag
                    c=by[name]
                    identities[name].add(actor)
                    c["n"]+=1
                    c["multiple"]+=int(entry.candidates>1)
                    for i,method in enumerate(entry._fields[:-1]):
                        result="unknown" if entry[i] is None else "correct" if entry[i]==session else "wrong"
                        c[method+"_"+result]+=1
            if key not in seen:
                check(first.unique_open!=session and first.latest_open!=session and
                      first.compatible!=session,"unseen session was predicted as open")
        for (t,u,k,a,o,_,chan),_ in bucket:
            key=u,k
            if key in closed:
                followed.add((key,closed[key]))
        for key in end-new:
            seen.pop(key,None)
            channels.pop(key,None)
            closed[key]=stamp
        for key in new:
            seen[key]=stamp
            closed.pop(key,None)
            channels[key]={row[-1] for row,_ in bucket if row[1:3]==key and row[3]=="log_in"}
        crossings["simultaneous_open_end"]+=len(new & end)
        crossings["end_keys"]+=len(end-new)
    crossings["distinct_ends_followed"]=len(followed)
    for name,c in by.items():
        c["actors"]=len(identities[name])
        for method in ("latest","latest_open","unique_open","compatible"):
            check(sum(c[method+"_"+s] for s in ("wrong","correct","unknown"))==c["n"],"partition")
    for v in VIEWS:
        total=by[v+"/all"]["n"]
        check(total==scored==len(events)-crossings["logins"],"cohort")
        for a,b in (("early","late"),("exit","other"),("available","unavailable")):
            check(total==by.get(v+"/"+a,{}).get("n",0)+by.get(v+"/"+b,{}).get("n",0),"counts")
    return dict(crossings=crossings,by=by)
