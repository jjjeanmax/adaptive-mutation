"""What can be said about a document version from passive service observations?

The masks describe displayed versions only. No classification of intent or
attribution to a particular consumer is possible from service traffic alone.
"""
from typing import NamedTuple


class Delivery(NamedTuple):
    resource: str
    time: int
    verb: str
    status: int
    length: int
    version: str


class Evidence(NamedTuple):
    visible: int
    prior: int
    count: int
    direct: int
    retained: int
    current_control: int


def versions(resource,old,new,start,stop,records):
    """Use a strict open interval in integer units of the adapter clock."""
    if (not all(type(v) is str and v for v in (resource,old,new)) or old==new
            or type(start) is not int or type(stop) is not int or not 0<=start<stop):
        raise ValueError('invalid version window')
    mask = count = 0
    for row in records:
        if type(row) is not Delivery or type(row.time) is not int:
            raise ValueError('invalid observation')
        if (row.resource!=resource or not start<row.time<stop or row.verb!='GET'
                or type(row.status) is not int or row.status!=200
                or type(row.length) is not int or row.length<=0):
            continue
        if row.version in (old,new):
            mask |= 1 if row.version==old else 2
            count += 1
    return mask,count


def observe(resource,old,new,initial_start,initial_end,changed,start,stop,records):
    """Receiver may retain an earlier document even after a second request."""
    if (type(changed) is not int or type(initial_end) is not int or type(start) is not int
            or not initial_end<changed<start or type(records) is not tuple):
        raise ValueError('invalid chronology or non-reusable observations')
    previous,_ = versions(resource,old,new,initial_start,initial_end,records)
    now,count = versions(resource,old,new,start,stop,records)
    return Evidence(now,previous,count,now or 3,(now|previous) if now else 3,2)
