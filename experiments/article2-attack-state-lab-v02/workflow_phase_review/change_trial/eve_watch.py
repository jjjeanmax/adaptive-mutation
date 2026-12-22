"""Two consecutive receiver observations in an isolated Linux test directory."""
from pathlib import Path
from uuid import uuid4

from . import eve_handle as base, run
from ..evaluate import require
from ..task_destination_events import event_location, events_only_baseline, reconcile

PLAN = 'f81c8329a6dd0675bf8d62676f9e96c78b98420a'
PEERS = (*base.PEERS,'events')


class Peer:
    call = base.f.s.Peer.call

    def __init__(self,stack,client,role,owner=None):
        self.role = role
        if owner is None:
            self.folder = '.lab02-watch-' + uuid4().hex
            self.sftp = stack.enter_context(client.open_sftp())
            self.sftp.get_channel().settimeout(18)
            self.sftp.mkdir(self.folder,mode=0o700)
            for name in ('eve_handle_sink.py','eve_handle_audit.py','eve_watch_sink.py',
                         'eve_watch_audit.py','eve_watch_events.py'):
                path = self.folder+'/'+name
                data = Path(__file__).with_name(name).read_bytes().replace(b'\r\n',b'\n')
                with self.sftp.file(path,'wx') as script:
                    script.write(data)
                with self.sftp.file(path,'rb') as script:
                    require(script.read()==data,'changed observer code')
        else:
            self.folder,self.sftp = owner.folder,owner.sftp
        require(role in ('events','sink','audit'),'unexpected role')
        self.pipe,self.out,self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -E -s -B -u eve_watch_{role}.py',timeout=18)
        stack.callback(self.pipe.close)

    def archive(self,path):
        self.pipe.close()
        require(self.out.read()==b'' and self.err.read()==b'' and self.out.channel.recv_exit_status()==0,
                'incomplete '+self.role)
        name = dict(events='events',sink='journal',audit='handle_audit')[self.role]
        base.f.output.copy(self,name,path)


class Watch:
    plan = PLAN

    @staticmethod
    def sink(stack,client):
        return Peer(stack,client,'sink')

    @staticmethod
    def monitors(stack,client,owner):
        events = Peer(stack,client,'events',owner)
        require(run.parse(events.out.readline(512).encode())=={'ready':True},'observer not ready')
        return dict(events=events,handle_audit=Peer(stack,client,'audit',owner))

    def begin(self,call,handles):
        self.handles = handles
        self.history = [call('events',dict(op='drain'))]
        self.first = {}

    def advance(self,call,coords):
        for coord in coords:
            call('sink',dict(coord,op='step'))
        self.history.append(call('events',dict(op='drain')))

    def assess(self,results,proof,tick):
        place = event_location(self.handles,self.history,proof,tick,base.f.s.TTL)
        opposite = {'local':'review','review':'local',None:None}[place]
        options = results['mechanism']['phases']
        agreed = reconcile(options,results['observed'],place)
        token = proof['reply']['operation']
        if proof['reply']['part']==1:
            self.first[token] = agreed
        results.update(dual=agreed, kernel=events_only_baseline(options,place),
                       held=self.first[token],
                       snapshot_error=reconcile(options,results['wrong_observer'],place),
                       events_error=reconcile(options,results['observed'],opposite),
                       common_error=reconcile(options,results['wrong_observer'],opposite),
                       crossed_dual=reconcile(options,results['crossed'],place),
                       lost_batch=reconcile(options,results['observed'],
                                            event_location(self.handles,self.history[:-1],proof,tick,base.f.s.TTL)))


def execute(dest,internal,receiver,dispatcher,sink):
    base.execute(dest,internal,receiver,dispatcher,sink,watch=Watch())
