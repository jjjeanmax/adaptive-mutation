import json
from types import SimpleNamespace
import unittest

import external170 as e


class Document(list):
    def embfile_count(self):
        return 2


class CheckPublicReport(unittest.TestCase):
    def test_summary(self):
        r = json.loads(e.OUT.read_text('utf-8'))
        self.assertEqual((r['sha256'],r['pages'],r['unique_uri']),(e.PIN,136,43))
        self.assertEqual(sum(r['web_hosts'].values()),40)
        self.assertEqual(r['embedded_files']+r['links_with_data_extension'],0)

    def test_pin(self):
        with self.assertRaises(ValueError):
            e.report(e.OUT)

    def test_links(self):
        doc = Document([SimpleNamespace(get_text=lambda: 'right to redact',get_links=lambda: [])]*68)
        with self.assertRaises(ValueError):
            e.examine(doc)
        urls = ['https://example.org/a.CSV?x=3']*2 + ['mailto:a@example.org','https://example.org/b?q=a.csv']
        doc[67] = SimpleNamespace(get_links=lambda:[dict(uri=u) for u in urls]+[{}],
            get_text=lambda:"most relevant incidents were restricted Monitoring system logs didn't have direct access")
        r = e.examine(doc)
        self.assertEqual((r['unique_uri'],r['links_with_data_extension'],r['embedded_files']),(3,1,2))
