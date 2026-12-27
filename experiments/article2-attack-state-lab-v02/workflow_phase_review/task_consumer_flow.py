"""Restricted symbolic arithmetic for local SQLite EXPLAIN streams.

Inputs must already be known to be integers. Never execute supplied SQL.
Only the recorded straight-line, two-input subset is supported.
"""
OPS = ('Init','Goto','Variable','Integer','Add','Subtract','Multiply','ResultRow','Halt')
ID_FIELD,VALUE_FIELD = 1,2


def clean(rows):
    """Retain opcode and integer operands, never text or bound values."""
    code = []
    for pc,row in enumerate(rows):
        if row[0]!=pc or row[1] not in OPS or row[6]!=0:
            return []
        code.append([OPS.index(row[1]),*row[2:5]])
    return code


def basis(plan):
    """Return exact affine coefficients on our bounded integer subset."""
    if type(plan) not in (list,tuple) or not 1<=len(plan)<=256:
        return None
    pc,seen,registers,result = 0,set(),{},None
    while 0<=pc<len(plan) and pc not in seen:
        seen.add(pc)
        line = plan[pc]
        if (type(line) not in (list,tuple) or len(line)!=4 or
                not all(type(v) is int and abs(v)<=2147483647 for v in line)):
            return None
        k,a,b,c = line
        if not 0<=k<len(OPS):
            return None
        op = OPS[k]
        if (pc==0)!=(op=='Init') or (result is not None and op!='Halt'):
            return None
        if op in ('Goto','Init'):
            pc = b
            continue
        if op=='Halt':
            return result if a==0 and len(seen)==len(plan) else None
        if op=='Variable':
            if a not in (1,2) or b<=0:
                return None
            registers[b] = (int(a==1),int(a==2),0)
        elif op=='Integer':
            if b<=0:
                return None
            registers[b] = (0,0,a)
        elif op=='ResultRow':
            if b!=1 or a not in registers:
                return None
            result = registers[a]
        else:
            if a not in registers or b not in registers or c<=0:
                return None
            left,right = registers[b],registers[a]
            if op=='Multiply':
                if left[:2]!=(0,0):
                    left,right = right,left
                if left[:2]!=(0,0):
                    return None
                val = tuple(left[2]*v for v in right)
            else:
                sign = 1 if op=='Add' else -1
                val = tuple(u+sign*v for u,v in zip(left,right))
            if sum(abs(v) for v in val)>1<<24:
                return None
            registers[c] = val
        pc += 1
    return None


def predict(plan, key, documents):
    """0 means insufficient evidence, agreement statuses -1 / 0 / +1."""
    coeff = basis(plan)
    influence = 0 if coeff is None else int(bool(coeff[0]))+2*int(bool(coeff[1]))
    def valid(k):
        return type(k) in (tuple,list) and len(k)==4 and all(type(v) is int and v>=0 for v in k)
    if not valid(key) or type(documents) not in (list,tuple):
        return influence,0
    allowed = set()
    for doc in documents:
        if (type(doc) not in (tuple,list) or len(doc)!=2 or not valid(doc[0])
                or type(doc[1]) is not int or doc[1] not in (ID_FIELD,VALUE_FIELD)):
            return influence,0
        if tuple(doc[0])==tuple(key):
            allowed.add(doc[1])
    if len(allowed)!=1 or influence not in (ID_FIELD,VALUE_FIELD):
        return influence,0
    return influence,1 if influence in allowed else -1
