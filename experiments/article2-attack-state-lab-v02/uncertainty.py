"""M7: selective decision gate; calibration must be measured on held-out validation data."""
import numpy as np
def assess_uncertainty(distribution,source_mask,*,min_confidence=.55,min_margin=.10,min_sources=1):
    p=np.asarray(distribution,dtype=float)
    if p.shape!=(6,) or not np.isfinite(p).all() or np.any(p<0) or not np.isclose(p.sum(),1,atol=1e-6):
        return {"accepted":False,"reason":"invalid_distribution","confidence":None,"margin":None}
    order=np.sort(p); conf=float(order[-1]); margin=float(order[-1]-order[-2]); available=sum(bool(v) for v in source_mask.values())
    reasons=[]
    if available<min_sources: reasons.append("insufficient_sources")
    if conf<min_confidence: reasons.append("low_confidence")
    if margin<min_margin: reasons.append("low_margin")
    return {"accepted":not reasons,"reason":"accepted" if not reasons else ",".join(reasons),"confidence":conf,"margin":margin,"available_sources":available}
