"""Compare dates of public incident updates at two organisations.

No message bodies or individual account data are saved. A creation time
is not a receipt time and is not proof of content before a later edit.
"""
from datetime import datetime
import json
from pathlib import Path
import re
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from hot415 import read_only, check, digest, save

PROVIDER = 'https://status.pipedream.com/api/v2/incidents/b0z0nrj3gdk9.json'
CLIENT = 'https://status.aha.io/api/v2/incidents/848660rgnv04.json'


def ms(iso):
    t = datetime.fromisoformat(iso)
    check(t.utcoffset().total_seconds()==0 and t.microsecond % 1000==0)
    return (t.toordinal()*86400+t.hour*3600+t.minute*60+t.second)*1000+t.microsecond//1000


def load(url):
    obj = json.loads(read_only(url))
    incident = obj.get('incident', obj)
    check(url.endswith('/'+incident['id']+'.json'))
    data = sorted(incident['incident_updates'],key=lambda x:x['created_at'])
    check(all(u['incident_id']==incident['id'] for u in data))
    check(len(set(u['id'] for u in data))==len(data))
    updates = [(ms(u['display_at']),ms(u['created_at']),ms(u['updated_at']),u['body'])
               for u in data]
    check(all(c<=u for _,c,u,_ in updates))
    offsets = [c-d for d,c,_,_ in updates if c!=d]
    summary = dict(n=len(data),revision=digest(updates),
                   modified=sum(c<u for _,c,u,_ in updates),
                   different_ms=offsets, incident_equals_first_display=(
                       ms(incident['created_at'])==updates[0][0]))
    return updates,summary


def audit():
    p,provider = load(PROVIDER)
    a,client = load(CLIENT)
    check('Pipedream' in a[0][3])
    milestones = []
    for _,c,u,body in p:
        for day,t in re.findall(r'(2026-12-\d\d) (?:at )?(\d\d:\d\d) UTC',body):
            event = ms(day+'T'+t+':00Z')
            milestones.append(dict(event_to_creation_ms=c-event, edited=c!=u,
                                   client_displayed_by_event=a[0][0]<=event,
                                   client_created_by_event=a[0][1]<=event))
    connect, = [c for _,c,_,b in p if b.startswith('Pipedream Connect is now available')]
    check(a[-1][3].lower().find('resolved')>=0)
    return dict(provider=provider, client=client, milestones=milestones,
                first_display_ms=a[0][0]-p[0][0], first_creation_ms=a[0][1]-p[0][1],
                connect_to_resolved_ms=a[-1][1]-connect)


if __name__=='__main__':
    result = audit()
    print(result)
    save('external416.json',result)
