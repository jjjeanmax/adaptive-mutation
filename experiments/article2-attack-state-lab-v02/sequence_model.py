"""M3: order-sensitive features; does not assume a linear ATT&CK kill chain."""
def extract_sequence_features(events, *, ngram_sizes=(2,3)):
    rows=sorted(events,key=lambda e:(float(e.get("occurred_s",0)),float(e.get("received_s",0))))
    tokens=["%s:%s:%s"%(e.get("source","unknown"),e.get("operation","unknown"),e.get("result","unknown")) for e in rows]
    transitions=list(zip(tokens,tokens[1:]))
    out={"sequence_length":len(tokens),"unique_transition_count":len(set(transitions)),
         "repeated_transition_fraction":(len(transitions)-len(set(transitions)))/max(1,len(transitions)),
         "ngram_counts":{}}
    for size in ngram_sizes:
        if not isinstance(size,int) or size<2: raise ValueError("ngram sizes must be integers >= 2")
        grams=[tuple(tokens[i:i+size]) for i in range(max(0,len(tokens)-size+1))]
        out["ngram_counts"][str(size)]={"unique":len(set(grams)),
          "repeated_fraction":(len(grams)-len(set(grams)))/max(1,len(grams))}
    times=[float(e.get("occurred_s",0)) for e in rows]
    gaps=[max(0.0,b-a) for a,b in zip(times,times[1:])]
    out["inter_event_gap_mean_s"]=sum(gaps)/len(gaps) if gaps else None
    return out
