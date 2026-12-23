"""Passive per-organization intake. Origin of the connection must be verified upstream."""
from copy import deepcopy
import json
import re

from . import task_cohort
from .evaluate import parse, require, roster_index
from .task_stream import MAX_LINE_BYTES, Registration


PROFILE = 'Lab02-organization-observer/1'


class OrganizationObserver:
    """One trusted origin, one registry, one clock and one independent failure domain.

    The transport supplies the verified organization separately from the line.
    The line repeats the organization for detection of accidental misrouting.
    Never derive the transport argument from a payload or select a peer by it.
    """
    def __init__(self, organization, enrollment, clock, *, commitment_policy=None, acceptance_policy=None):
        require(type(organization) is str and re.fullmatch('[a-z0-9][a-z0-9_-]{0,62}', organization),
                'expected canonical organization pseudonym')
        require(type(enrollment) is dict and enrollment.keys() == {'organization_id', 'roster', 'sources'}
                and enrollment['organization_id'] == organization and type(enrollment['roster']) is list,
                'foreign enrollment')
        self._organization = organization
        self._sources = deepcopy(enrollment['sources'])
        self._grids = roster_index(enrollment['roster'], task_bound=True)
        require(all(k[4] == clock.domain for k in self._grids), 'foreign clock')
        if acceptance_policy is not None:
            require(commitment_policy is None, 'use only one scope policy')
            from .task_accepted_scope import AcceptedScope
            self._cohort = AcceptedScope(self._grids, self._sources, acceptance_policy)
            self._decode_events = self._cohort.events
        elif commitment_policy is None:
            self._cohort = task_cohort.Cohort(self._grids, self._sources)
            self._decode_events = None
        else:
            from .task_commitment import Commitments
            self._cohort = Commitments(self._grids, self._sources, commitment_policy)
            self._decode_events = self._cohort.events
        self._registration = Registration(clock)
        self._started = False

    def submit(self, transport_organization, line):
        """Register or record a timed failure confined to this observer."""
        if type(transport_organization) is not str or transport_organization != self._organization:
            return self._registration.register(failure='foreign_organization')
        if type(line) is not bytes or not 0 < len(line) <= MAX_LINE_BYTES:
            return self._registration.register(failure='invalid_record')
        return self._registration.register(line)

    def _decode(self, batch):
        for arrived, raw in batch:
            outer = parse(raw.decode('utf-8'))
            require(type(outer) is dict and outer.keys() == {'organization_id', 'event'}
                    and outer['organization_id'] == self._organization,
                    'unbound organization')
            # Decode through the unmodified single-organization input contract.
            line = json.dumps(outer['event'], allow_nan=False)
            if self._decode_events is None:
                yield from task_cohort.events([(arrived, line)], self._sources)
            else:
                yield from self._decode_events([(arrived, line)])

    def observe(self):
        require(not self._started, 'only one consumer per registration')
        self._started = True
        for row in task_cohort.stream(self._grids, self._cohort, self._registration, self._decode):
            yield dict(profile=PROFILE, organization_id=self._organization, decision=row)
