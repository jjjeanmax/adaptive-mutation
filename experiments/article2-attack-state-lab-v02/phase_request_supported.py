"""Restrict a proposed refinement using support across distinct development families."""


class Supported:
    def __init__(self,records):
        seen = {}
        for family,key,label in records:
            if family is None or type(label) is not int or not 0<=label<6:
                raise ValueError('invalid development support')
            seen.setdefault(key,{}).setdefault(label,set()).add(family)
        self.counts = {key:tuple(len(by_class.get(i,())) for i in range(6))
                       for key,by_class in seen.items()}

    def choose(self,key,baseline,proposal):
        """Return the single-answer-only control and the supported alternative."""
        if type(baseline) is not int or not 1<=baseline<=63:
            return 63,63
        if (type(proposal) is not int or not 1<=proposal<=63 or baseline.bit_count()==1
                or proposal.bit_count()!=1 or not baseline&proposal):
            return baseline,baseline
        count = self.counts.get(key)
        if count is not None and count[proposal.bit_length()-1]>=2:
            if not any(n and baseline&(1<<i) and proposal!=(1<<i) for i,n in enumerate(count)):
                return proposal,proposal
        return proposal,baseline
