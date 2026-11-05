"""Exact selector indexing around the unchanged historical window builder.

All bindings still pass the original validator, including bindings that will
not match any event. Only impossible event_id candidates are skipped. Generic
session/request bindings and the original candidate order are retained. The
original builder/resolver, module globals and frozen source bytes are untouched.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import types

import enterprise_context as original

ORIGINAL_SOURCE_SHA256 = '576c6e68a3c59835c95b8fe8a386185a6c48b3d708c69e1ee37a779e66d78ebe'


def build_windows(events, *, window_seconds=1, identity_enrichment=None, trusted_proxies=()):
    """Use the original code/validation with a private per-call exact index."""
    if hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest() != ORIGINAL_SOURCE_SHA256:
        raise ValueError('pinned original enterprise window implementation changed')
    state = {'bindings': None, 'generic': None, 'by_event': None}
    resolver = original._resolve

    def indexed_resolve(event, bindings, proxies):
        # The cloned original builder calls original._bindings once before
        # this point. Never validate only a selected slice or trust raw input.
        if state['bindings'] is None:
            generic, by_event = [], {}
            for position, binding in enumerate(bindings):
                selector = binding[1]
                if 'event_id' in selector:
                    by_event.setdefault(selector['event_id'], []).append((position, binding))
                else:
                    generic.append((position, binding))
            state.update(bindings=bindings, generic=generic, by_event=by_event)
        elif bindings is not state['bindings']:
            raise ValueError('original builder unexpectedly replaced validated bindings')
        # _resolve compares str(observed.get(key,"")) with the validated
        # string selector, including non-string/missing input event IDs.
        matching = state['by_event'].get(str(event.get('event_id', '')), ())
        candidates = sorted([*state['generic'], *matching], key=lambda value: value[0])
        return resolver(event, [binding for _, binding in candidates], proxies)

    function = original.build_windows
    private_globals = dict(function.__globals__)
    private_globals['_resolve'] = indexed_resolve
    clone = types.FunctionType(function.__code__, private_globals, function.__name__, function.__defaults__, function.__closure__)
    clone.__kwdefaults__ = dict(function.__kwdefaults__ or {})
    return clone(events, window_seconds=window_seconds, identity_enrichment=identity_enrichment,
                 trusted_proxies=trusted_proxies)
