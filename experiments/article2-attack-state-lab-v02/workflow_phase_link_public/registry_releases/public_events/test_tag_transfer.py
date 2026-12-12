import unittest
from datetime import datetime

from .tag_transfer import assess


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.production = datetime.fromisoformat("2018-07-12T10:40:00.478Z")
        self.event = {"ref": "v3.7.2", "utc": "2018-07-12T10:39:47Z"}

    def test_exact_or_single_lowercase_prefix(self):
        for ref in ("v3.7.2", "3.7.2", "V3.7.2", "vv3.7.2", "3.7.20", "release-3.7.2"):
            matches = assess("3.7.2", self.production, [dict(self.event, ref=ref)], {10: 15})
            self.assertEqual(matches["prior_matching_events"], int(ref in {"v3.7.2", "3.7.2"}))
        both = [self.event, dict(self.event, ref="3.7.2")]
        self.assertEqual(assess("3.7.2", self.production, both, {10: 15})["status"],
                         "no_unique_prior_tag_in_visible_records")

    def test_time_resolution_and_missing_hour(self):
        event = dict(self.event, utc="2018-07-12T10:40:00Z")
        self.assertEqual(assess("3.7.2", self.production, [event], {})["status"],
                         "publication_hour_missing_from_index")
        self.assertEqual(assess("3.7.2", self.production, [event], {10: 10})["status"],
                         "no_unique_prior_tag_in_visible_records")
