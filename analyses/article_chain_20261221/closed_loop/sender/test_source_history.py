from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

import source_history as h


class History(TestCase):
    def test_before_pickup_matches_both_predecessors_and_rejects_damage(self):
        names = {'workflow_phase_review/task_lineage.py', 'workflow_phase_review/task_replay.py'}
        self.assertEqual(set(h.PICKUP), names)
        live = {k:(h.LAB/k).read_bytes().replace(b'\r\n',b'\n') for k in names}
        prior = h.at_a4bc3c2(live)
        for k in names:
            self.assertEqual(sha256(prior[k]).hexdigest(), (h.NAMESPACES | h.ROUTING)[k]['current'])
            with self.assertRaises(ValueError):
                h.at_a4bc3c2({k:live[k]+b' '})
            with patch.dict(h.PICKUP[k], edits=[]), self.assertRaises(ValueError):
                h.at_a4bc3c2(live)

    def test_registered_key_changes_preserve_archives_and_reject_damage(self):
        replay = 'workflow_phase_review/task_replay.py'
        cohort = 'workflow_phase_review/task_cohort.py'
        self.assertEqual(set(h.ROUTING), {replay, cohort})
        live = {k:(h.LAB/k).read_bytes().replace(b'\r\n',b'\n') for k in h.ROUTING}
        prior = h.at_1afebd1(live)
        manifest = json.loads((h.HERE.parents[1]/'authority51/internal/code.json').read_bytes())
        self.assertEqual(sha256(prior[replay]).hexdigest(), manifest[replay])
        self.assertEqual(sha256(prior[cohort]).hexdigest(), h.RECEIVERS[cohort]['current'])
        early = json.loads((h.HERE/'observed/code.json').read_bytes())
        for key, raw in live.items():
            self.assertNotEqual(prior[key], raw)
            self.assertEqual(sha256(h.original(key, raw)).hexdigest(), early[key])
            with self.assertRaises(ValueError):
                h.at_1afebd1({key:raw+b' '})
            with patch.dict(h.ROUTING[key], edits=[]), self.assertRaises(ValueError):
                h.at_1afebd1(live)

    def test_receiver_delta_rebuilds_cohort_before_historical_call_check(self):
        self.assertEqual(set(h.RECEIVERS),{'workflow_phase_review/task_cohort.py',
                                           'workflow_phase_review/task_delegation.py'})
        for name in h.RECEIVERS:
            raw = (h.LAB/name).read_bytes().replace(b'\r\n',b'\n')
            previous = h.at_fb62c55({name:raw})[name]
            self.assertNotEqual(raw,previous)
            self.assertEqual(sha256(previous).hexdigest(), (h.SCOPE | h.CALLS)[name]['current'])
            with patch.dict(h.RECEIVERS[name],edits=[]), self.assertRaises(ValueError):
                h.at_fb62c55({name:raw})
            with self.assertRaises(ValueError):
                h.at_fb62c55({name:raw+b' '})

    def test_zone_delta_preserves_exact_sources_and_checks_both_ends(self):
        name, = h.ZONES
        raw = (h.LAB/name).read_bytes().replace(b'\r\n',b'\n')
        original = h.at_78d75fd({name:raw})[name]
        self.assertEqual(sha256(original).hexdigest(), h.CALLS[name]['current'])
        self.assertNotEqual(original, raw)
        with patch.dict(h.ZONES[name], edits=[]), self.assertRaises(ValueError):
            h.at_78d75fd({name:raw})
        with self.assertRaises(ValueError):
            h.at_78d75fd({name:raw+b' '})
        for values in ({}, {'task_service.py':'0'*64}):
            with self.assertRaises(ValueError):
                h.before_zone_digests(values)

    def test_scoped_calls_preserve_both_posting_manifests(self):
        source = {name:(h.LAB/name).read_bytes().replace(b'\r\n',b'\n') for name in h.CALLS}
        self.assertEqual(set(source),{'workflow_phase_review/task_service.py',
                                      'workflow_phase_review/task_cohort.py'})
        prior = h.at_6f7815c(source)
        for folder in ('posting46/internal','posting46/mtd'):
            manifest = json.loads((h.HERE.parents[1]/folder/'code.json').read_bytes())
            for name in source.keys() & manifest.keys():
                self.assertEqual(sha256(prior[name]).hexdigest(),manifest[name])
            self.assertIn('workflow_phase_review/task_service.py', manifest)
        for name in source:
            with patch.dict(h.CALLS[name],edits=[]), self.assertRaises(ValueError):
                h.at_6f7815c(source)
            with self.assertRaises(ValueError):
                h.at_6f7815c({name:source[name]+b' '})

    def test_partial_origin_fix_preserves_worker_and_recipient_archives(self):
        source = {name:(h.LAB/name).read_bytes().replace(b'\r\n',b'\n') for name in h.ORIGIN}
        self.assertEqual(set(source),{'workflow_phase_review/task_service.py'})
        name, = source
        prior = h.at_97fc36a(source)[name]
        self.assertNotEqual(prior,source[name])
        for folder in ('pool45/observed','pool45/observed_mtd','write45/internal','write45/mtd'):
            manifest = json.loads((h.HERE.parents[1]/folder/'code.json').read_bytes())
            self.assertEqual(sha256(prior).hexdigest(),manifest[name])
        with patch.dict(h.ORIGIN[name],edits=[]), self.assertRaises(ValueError):
            h.at_97fc36a(source)
        with self.assertRaises(ValueError):
            h.at_97fc36a({name:source[name]+b' '})

    def test_scoped_operation_checks_preserve_producer_bytes(self):
        source = {name:(h.LAB/name).read_bytes().replace(b'\r\n',b'\n') for name in h.SCOPE}
        self.assertEqual(len(source),4)
        rebuilt = h.at_30e51bf(source)
        studies = ('authority29', 'binding37', 'binding37/direct', 'checkpoint', 'control34',
                   'delivery30', 'demand41', 'enrollment', 'fieldtrace32', 'influence31',
                   'intake33', 'obligation36', 'obligation36/watch', 'receiver28',
                   'request40', 'revision32')
        folders = [h.HERE/'observed'] + [h.HERE.parent/s/run for s in studies
                                          for run in ('observed','observed_mtd')]
        for folder in folders:
            path = folder / 'code.json'
            manifest = json.loads(path.read_bytes())
            keys = manifest.keys() & source.keys()
            self.assertEqual(len(keys), 4 if 'intake33' in folder.parts else 3)
            if {'request40','demand41'}.intersection(folder.parts):
                files = rebuilt
            elif {'obligation36','binding37'}.intersection(folder.parts):
                files = h.at_49f0589(source)
            else:
                files = h.collected_sources(source)
            for name in keys:
                self.assertEqual(sha256(files[name]).hexdigest(), manifest[name], str(path))
        for name, raw in source.items():
            with self.assertRaises(ValueError):
                h.at_30e51bf({name:raw+b' '})
            with patch.dict(h.SCOPE[name],edits=[]), self.assertRaises(ValueError):
                h.at_30e51bf(source)

    def test_intermediate_manifest_and_bad_reconstruction(self):
        manifest = json.loads((h.HERE.parent/'binding37'/'observed'/'code.json').read_bytes())
        for module in ('task_service.py', 'task_cohort.py'):
            with self.subTest(module=module):
                name = 'workflow_phase_review/' + module
                raw = (h.LAB/name).read_bytes().replace(b'\r\n',b'\n')
                middle = h.at_49f0589({name:raw})[name]
                self.assertEqual(sha256(middle).hexdigest(),manifest[name])
                self.assertNotEqual(middle,raw)
                self.assertNotEqual(middle,h.original(name,raw))
                with self.assertRaises(ValueError):
                    h.at_49f0589({name:raw+b' '})
                with patch.dict(h.INTERMEDIATE[name],edits=[]):
                    with self.assertRaises(ValueError):
                        h.at_49f0589({name:raw})

    def test_exact_sources_and_no_change_to_live_files(self):
        manifest = json.loads((h.HERE/'observed'/'code.json').read_bytes())
        current = {name:(h.LAB/name).read_bytes().replace(b'\r\n',b'\n') for name in h.DELTAS}
        original = h.collected_sources(current)
        self.assertEqual(len(current),4)
        for name, raw in current.items():
            self.assertNotEqual(raw,original[name])
            self.assertEqual(sha256(original[name]).hexdigest(),manifest[name])
            with self.assertRaises(ValueError):
                h.original(name,raw+b' ')
        with self.assertRaises(ValueError):
            h.collected_digests({'task_service.py':'0'*64})

    def test_damaged_delta_and_unrelated_changed_file(self):
        name = 'workflow_phase_review/task_service.py'
        with patch.dict(h.DELTAS[name],edits=[]):
            with self.assertRaises(ValueError):
                h.original(name,(h.LAB/name).read_bytes().replace(b'\r\n',b'\n'))
        self.assertEqual(h.original('unrelated',b'x'),b'x')
