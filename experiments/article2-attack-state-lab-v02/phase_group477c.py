"""Online estimates of continued assignment, without individual identifiers."""
from collections import Counter, defaultdict

RULES=('stay','current','prior','context')


class Changes:
    def __init__(self):
        self.rows=defaultdict(Counter)
        self.ready=False

    @staticmethod
    def keys(obs):
        stage,team,wait,person=obs
        return ((team,stage,wait,person),(team,stage,wait),(team,stage),(team,),())

    def add(self, obs, label):
        if self.ready or type(label) is not bool:
            raise ValueError('invalid training')
        for k in self.keys(obs):
            self.rows[k][label]+=1

    def freeze(self):
        if not self.rows[()]:
            raise ValueError('empty training data')
        self.ready=True

    def predict(self, obs):
        if not self.ready:
            raise ValueError('unfrozen')
        def probability(k):
            c=self.rows.get(k,{})
            return (1+c.get(True,0),2+sum(c.values()))
        keys=self.keys(obs)
        choice=next((k for k in keys if sum(self.rows.get(k,{}).values())>=20),())
        return ((0,1),(int(obs[1]),1),probability(()),probability(choice))


class Snapshot:
    def __init__(self):
        self.anchor=None
        self.wait=False

    def accept(self,stage,team,person,waiting):
        if stage=='In Progress':
            self.anchor=team,person
            self.wait=False
        if self.anchor is None:
            return None
        self.wait |= waiting
        group,owner=self.anchor
        changed=None if '' in (person,owner) or '-' in (person,owner) else person!=owner
        return stage,group!=team,self.wait,changed
