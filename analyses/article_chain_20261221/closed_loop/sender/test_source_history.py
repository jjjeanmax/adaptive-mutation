from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

import source_history as h


class History(TestCase):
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
