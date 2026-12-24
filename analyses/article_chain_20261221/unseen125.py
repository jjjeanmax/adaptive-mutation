from veto125 import prepare,predict,clean,edges
from collections import Counter
import json
from pathlib import Path
def run(root):
    info,fit,fresh=prepare(root)
    result=Counter()
    for doc in fresh():
        if not clean(doc):
            continue
        choices,_=predict(doc,fit)
        target,_=edges(doc,initial=False)
        for cid,link in target.items():
            if cid not in choices:continue
            rule=choices[cid][2]
            if rule.parent is None:continue
            correct=rule.parent==link.parent and link.kind=='CHILD_OF'
            result[rule.reason+('_correct' if correct else '_wrong')]+=1
    return dict(result)
if __name__=='__main__':
    import sys
    print(json.dumps(run(Path(sys.argv[1])),sort_keys=True))
