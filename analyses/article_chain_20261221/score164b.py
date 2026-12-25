"""Independent record validation for a model at the executor."""
from pathlib import Path
import sys

import capture164b as capture
import score164 as base
from capture164b import check, save

TIME = 'ec0e2b209cdf47a7bc99d43b14ed73de2e757eb98555e2c5dadc22ace61e1f96'


def validate(arm, mode, expected):
    (issued,decoded,empty,sent,arrived,before,closed),events = arm
    check(type(decoded) is int and empty is None and type(arrived) is int
          and events and arrived<=decoded<=events[0][0])
    if mode==3:
        check(type(issued) is int and 0<=sent<=arrived<=decoded<=issued<=events[0][0])
        # The ordinary receipt check for a prepared answer starts here
        # at the internal hand-off to SQLite, after the network dispatch.
        start = sent = issued
        mode = 2
    else:
        start = arrived
    base.validate(([issued,None,None,sent,
                    start,before,closed],events),mode,expected)


def measurements():
    yield from base.measurements(t=capture,stem='times164b',stamp=TIME,validate=validate)


def evaluate(root):
    return base.evaluate(root,source=measurements,names=capture.NAMES,stamp=TIME,at_service=True)


if __name__=='__main__':
    save('score164b',evaluate(Path(sys.argv[1])),sys.argv[2:])
