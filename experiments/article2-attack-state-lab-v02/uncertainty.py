"""M7 selective prediction and validation-only confidence calibration."""
import numpy as np

def assess_uncertainty(distribution,source_mask,*,min_confidence=.55,min_margin=.10,min_sources=1):
    p=np.asarray(distribution,dtype=float)
    if p.shape!=(6,) or not np.isfinite(p).all() or np.any(p<0) or not np.isclose(p.sum(),1,atol=1e-6):
        return {"accepted":False,"reason":"invalid_distribution","confidence":None,"margin":None}
    order=np.sort(p);conf=float(order[-1]);margin=float(order[-1]-order[-2])
    available=sum(bool(v) for v in source_mask.values());reasons=[]
    if available<min_sources:reasons.append("insufficient_sources")
    if conf<min_confidence:reasons.append("low_confidence")
    if margin<min_margin:reasons.append("low_margin")
    return {"accepted":not reasons,"reason":"accepted" if not reasons else ",".join(reasons),
      "confidence":conf,"margin":margin,"available_sources":available}

def calibrate_uncertainty(distributions,labels,source_masks,*,max_selective_risk=.10,min_coverage=.70,min_sources=1):
    """Choose confidence/margin gates on validation only; maximize coverage under risk bound."""
    p=np.asarray(distributions,dtype=float);y=np.asarray(labels,dtype=int)
    if p.ndim!=2 or p.shape[1]!=6 or len(y)!=len(p) or len(source_masks)!=len(p) or not len(y):
        raise ValueError("invalid validation arrays")
    confidence=np.max(p,axis=1);ordered=np.sort(p,axis=1);margin=ordered[:,-1]-ordered[:,-2]
    conf_grid=sorted(set([0.0,.5,.55,.6,.65,.7,.75,.8,.85,.9,.95,1.000001]+np.quantile(confidence,[0,.1,.25,.5,.75,.9,1]).tolist()))
    margin_grid=sorted(set([0.0,.05,.1,.15,.2,.25,.3,.4,.5,1.000001]+np.quantile(margin,[0,.1,.25,.5,.75,.9,1]).tolist()))
    best=None
    for c in conf_grid:
      for m in margin_grid:
        accepted=np.asarray([sum(bool(v) for v in mask.values())>=min_sources for mask in source_masks])
        accepted &= confidence>=c
        accepted &= margin>=m
        coverage=float(np.mean(accepted))
        if coverage<min_coverage or not np.any(accepted):continue
        risk=float(np.mean(np.argmax(p[accepted],axis=1)!=y[accepted]))
        if risk<=max_selective_risk:
            candidate=(coverage,-risk,-c,-m,float(c),float(m),risk)
            if best is None or candidate[:4]>best[:4]:best=candidate
    if best is None:
        # No gate satisfies the risk/coverage contract; fail closed rather than claim calibrated confidence.
        return {"min_confidence":1.000001,"min_margin":1.000001,"min_sources":min_sources,
          "validation_coverage":0.0,"validation_selective_risk":None,
          "calibrated":False,"reason":"no_threshold_met_risk_and_coverage_constraints"}
    return {"min_confidence":best[4],"min_margin":best[5],"min_sources":min_sources,
      "validation_coverage":best[0],"validation_selective_risk":best[6],
      "calibrated":True,"reason":"validation_risk_coverage_constraint"}
