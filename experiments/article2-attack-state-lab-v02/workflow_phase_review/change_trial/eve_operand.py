"""Paired source-attribution checks using the existing isolated trial transport."""
from . import eve_dependency as trial
from .eve_operand_peer import POLICIES
from ..task_operand import decide

PLAN = 'ce75b53a990645ebcc160c56cffcf141298c426c'


class Peer(trial.Peer):
    scripts = trial.Peer.scripts + ('eve_operand_peer.py',)


def estimate(common,source,worker,audit,tick):
    identity = {k:common[k] for k in ('session','task','version','operation')}
    return decide(identity,source,worker,audit,tick,trial.TTL)


def execute(folder,source,worker,sink):
    trial.execute(folder,source,worker,sink,peer_cls=Peer,plan=PLAN,estimator=estimate,
                  worker_fields=('rows','row_ids'),policies=POLICIES)
