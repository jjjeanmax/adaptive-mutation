"""Six-state telemetry models. The historical M6 interface remains unchanged."""
from dataclasses import dataclass

import numpy as np
from scipy.optimize import minimize_scalar
from scipy.special import log_softmax
from scipy.spatial import cKDTree
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

class SupervisedStateEstimator:
    """Six-state estimator trained on labeled telemetry windows (train split only)."""
    def __init__(self, feature_names, *, random_state=17, C=1.0):
        self.feature_names=tuple(feature_names)
        self.model=make_pipeline(StandardScaler(),LogisticRegression(
            max_iter=3000,class_weight="balanced",C=float(C),random_state=random_state))
        self.fitted_=False
    def _matrix(self, rows):
        if isinstance(rows,np.ndarray):
            x=np.asarray(rows,dtype=float)
        else:
            x=np.asarray([[float(f.get(k,0.0)) for k in self.feature_names] for r,f in rows],dtype=float)
        if x.ndim!=2 or not np.isfinite(x).all():raise ValueError("non-finite or invalid feature matrix")
        return x
    def fit(self, rows):
        y=np.asarray([int(r["state_label"]) for r,f in rows],dtype=int)
        if len(y)<12 or np.any((y<0)|(y>5)):raise ValueError("state labels must be in q0-q5 and contain sufficient rows")
        if set(y.tolist())!=set(range(6)):raise ValueError("training split must contain all six states q0-q5")
        self.model.fit(self._matrix(rows),y);self.fitted_=True;return self
    def predict_proba(self, rows):
        if not self.fitted_:raise RuntimeError("state estimator is not fitted")
        return self.model.predict_proba(self._matrix(rows))
    def predict(self, rows):
        return np.argmax(self.predict_proba(rows),axis=1)


@dataclass(frozen=True)
class StateDecision:
    probabilities: tuple
    possible: tuple
    reason: str


class CalibratedStateEstimator(SupervisedStateEstimator):
    """Train on one cohort, calibrate on disjoint families, then freeze.

    The probability vector describes the fitted model, including on rejected
    observations. Only possible is a decision. A full set is inconclusive.
    """
    def __init__(self, feature_names, *, C=0.25, min_probability=0.80):
        names = tuple(feature_names)
        if not names or len(set(names)) != len(names) or not 0 < min_probability <= 1:
            raise ValueError("distinct features and a valid confidence threshold required")
        super().__init__(names, C=C)
        self.min_probability = min_probability
        self.calibrated_ = False

    def _matrix(self, rows):
        if not isinstance(rows, np.ndarray):
            rows = list(rows)
            if any(set(features) != set(self.feature_names) for _, features in rows):
                raise ValueError("explicit feature schema required")
        values = super()._matrix(rows)
        if values.shape[1] != len(self.feature_names):
            raise ValueError("unexpected feature count")
        return values

    @staticmethod
    def _cohort(rows):
        groups = set()
        for r, _ in rows:
            g, y = r.get('family'), r.get('state_label')
            if not isinstance(g, str) or not g.strip() or type(y) is not int or y not in range(6):
                raise ValueError("family and state label required")
            groups.add(g)
        if not groups:
            raise ValueError("empty cohort")
        return groups

    def fit(self, rows):
        if self.fitted_:
            raise RuntimeError("create a fresh model to refit")
        rows = list(rows)
        self.training_families_ = self._cohort(rows)
        super().fit(rows)
        self.reference_ = cKDTree(self.model[0].transform(self._matrix(rows)))
        return self

    def _distance(self, x):
        return self.reference_.query(self.model[0].transform(x), k=1)[0]

    def calibrate(self, rows):
        if not self.fitted_ or self.calibrated_:
            raise RuntimeError("fit once, then calibrate once")
        rows = list(rows)
        if self.training_families_ & self._cohort(rows):
            raise ValueError("calibration family was used during training")
        labels = np.asarray([r["state_label"] for r, _ in rows])
        if set(labels) != set(range(6)):
            raise ValueError("incomplete calibration cohort")
        x = self._matrix(rows)
        scores = self.model.decision_function(x)

        def loss(log_temperature):
            logp = log_softmax(scores / np.exp(log_temperature), axis=1)
            return -logp[np.arange(len(labels)), labels].mean()

        optimum = minimize_scalar(loss, bounds=(-3., 3.), method="bounded")
        if not optimum.success or not np.isfinite(optimum.fun):
            raise ValueError("temperature calibration failed")
        self.temperature_ = float(np.exp(optimum.x))
        self.support_radius_ = float(np.quantile(self._distance(x), .99, method="higher"))
        self.calibrated_ = True
        return self

    def predict_proba(self, rows):
        if not self.calibrated_:
            raise RuntimeError("not calibrated")
        scores = self.model.decision_function(self._matrix(rows))
        return np.exp(log_softmax(scores / self.temperature_, axis=1))

    def predict(self, rows):
        raise RuntimeError("use decisions with explicit availability, or predict_proba for analysis")

    def decisions(self, rows, available):
        x = self._matrix(rows)
        flags = list(available)
        if len(x) != len(flags) or any(type(flag) is not bool for flag in flags):
            raise ValueError("explicit availability for each observation required")
        probabilities = self.predict_proba(x)
        results = []
        for p, distance, ready in zip(probabilities, self._distance(x), flags):
            q = int(np.argmax(p))
            reason = ("unobserved" if not ready else
                      "shift" if distance > self.support_radius_ else
                      "uncertain" if p[q] < self.min_probability else "supported")
            results.append(StateDecision(tuple(map(float, p)),
                                         (q,) if reason == "supported" else tuple(range(6)),
                                         reason))
        return results


class SequenceStateEstimator:
    """Frozen numeric head for causal symbol counts. Does not read reference labels."""
    def __init__(self, parameters):
        names = parameters['terms']
        if (type(names) is not list or not names or
                not all(isinstance(s, str) and s for s in names) or len(names) != len(set(names))):
            raise ValueError('invalid symbol vocabulary')
        self.index = {term: i for i, term in enumerate(names)}
        self.weights = np.array(parameters['weights'], dtype=float)
        self.bias = np.array(parameters['bias'], dtype=float)
        self.temp = parameters['temperature']
        self.threshold = parameters['threshold']
        if not (self.weights.shape == (6, len(names)) and self.bias.shape == (6,)
                and np.isfinite(self.weights).all() and np.isfinite(self.bias).all()
                and type(self.temp) is float and .05 <= self.temp <= 20.
                and type(self.threshold) is float and 0 <= self.threshold <= 1):
            raise ValueError('invalid six-state parameters')
        self.weights.setflags(write=False)
        self.bias.setflags(write=False)

    def score(self, row, status):
        if status not in ('observed', 'empty_window', 'missing_source', 'recovering'):
            raise ValueError('missing observation quality')
        if status in ('missing_source', 'recovering'):
            return StateDecision((), tuple(range(6)), status)
        scores = self.bias.copy()
        known = False
        for token, value in row.items():
            if not isinstance(token, str) or not np.isfinite(value) or value < 0:
                raise ValueError('invalid sequence projection')
            j = self.index.get(token)
            if j is not None and value > 0:
                scores += self.weights[:, j] * value
                known = True
        if not np.isfinite(scores).all():
            raise ValueError('unrepresentable score')
        p = np.exp((scores - scores.max()) / self.temp)
        p /= p.sum()
        winner = int(p.argmax())
        reason = (status if status != 'observed' else 'unseen' if not known else
                  'uncertain' if p[winner] < self.threshold else 'supported')
        phases = (winner,) if reason == 'supported' else tuple(range(6))
        return StateDecision(tuple(map(float, p)), phases, reason)


def estimate_state(technique_scores, anomaly_score=0.0, min_evidence=.35):
    """Legacy heuristic adapter retained for compatibility; not used for r07 model fitting."""
    evidence=np.zeros(6,float);matched=[]
    mapping={"active_network_scanning":(1,),"network_service_discovery":(1,3),
      "brute_force":(2,),"password_spraying":(2,),"web_wordlist_scanning":(1,),
      "vulnerability_scanning":(1,2),"exploit_public_facing_application":(2,),
      "account_discovery":(1,3),"remote_system_discovery":(3,),"remote_services":(3,4),
      "data_from_local_system":(5,),"exfiltration_over_c2_channel":(5,),
      "api_enumeration":(1,3),"idor_object_enumeration":(2,3),"application_fuzzing":(1,2)}
    for item in technique_scores:
        behavior=item["behavior"];score=float(item["score"])
        if behavior in mapping and 0<=score<=1:
            matched.append(behavior)
            for q in mapping[behavior]:evidence[q]+=score/len(mapping[behavior])
    evidence[0]=max(0.0,1.0-min(1.0,max(0.0,float(anomaly_score))/max(min_evidence,1e-9)))
    if evidence.sum()<=0:return {"distribution":[0.0]*6,"predicted_state":None,"evidence_behaviors":matched,"status":"insufficient_evidence"}
    p=evidence/evidence.sum();order=np.sort(p);best=int(np.argmax(p))
    return {"distribution":p.tolist(),"predicted_state":best if order[-1]>=min_evidence else None,
      "evidence_behaviors":matched,"status":"estimated" if order[-1]>=min_evidence else "uncertain",
      "top_margin":float(order[-1]-order[-2])}
