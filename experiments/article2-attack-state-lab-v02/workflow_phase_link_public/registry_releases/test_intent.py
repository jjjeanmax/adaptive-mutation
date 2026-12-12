import unittest

from .intent import ISSUE_EVENTS, PACKAGE, REPO, owner_references, pages, score_release


class ReleaseIntentTests(unittest.TestCase):
    def setUp(self):
        self.version = "0.7.30"
        self.published = "2021-10-22T16:16:08.807Z"
        self.ref = {"created_at": "2021-10-22T16:15:09Z", "manifest": (PACKAGE, self.version),
                    "event_id": 1, "sha": "a" * 40}

    def score(self, refs, registry_sha=None):
        return score_release(self.version, self.published, registry_sha, refs)

    def test_strictly_prior_source_and_githead_held_apart(self):
        ref = self.ref
        self.assertEqual(self.score([ref])["evidence"]["nominal_lead_ms"], 59807)
        self.assertEqual(self.score([ref])["result"], "version_preparation_observed")
        self.assertIsNone(self.score([ref])["postpublication_githead_match"])
        self.assertIs(self.score([ref], "b" * 40)["postpublication_githead_match"], False)
        for utc in ("2021-10-22T16:16:08Z", "2021-10-22T16:16:09Z"):
            self.assertEqual(self.score([dict(ref, created_at=utc)])["result"], "unknown")

    def test_missing_evidence_and_conflicting_revisions(self):
        ref = self.ref
        for refs in ([], [dict(ref, manifest=(PACKAGE, "0.7.31"))],
                     [ref, dict(ref, sha="b" * 40)],
                     [ref, dict(ref, manifest=None, sha="b" * 40)]):
            self.assertEqual(self.score(refs)["result"], "unknown")

    def test_foreign_actor_and_repository_are_not_selected(self):
        owner = {"id": 123, "login": "owner"}
        sha = "a" * 40
        event = {"event": "referenced", "id": 1, "created_at": self.ref["created_at"],
                 "commit_id": sha, "actor": owner, "commit_url": REPO + "/commits/" + sha}
        count, refs = owner_references([dict(event, actor={"id": 4, "login": "owner"}),
                                        dict(event, commit_url="https://example.org/foreign")],
                                       owner, lambda url: self.fail(url))
        self.assertEqual((count, refs), (2, []))

    def test_full_page_requires_continuation_and_unique_ids(self):
        first = [{"id": n} for n in range(100)]
        second = [{"id": 100}]
        def read(url):
            return {ISSUE_EVENTS + "?per_page=100&page=1": first,
                    ISSUE_EVENTS + "?per_page=100&page=2": second}[url]
        self.assertEqual(list(pages(read)), first + second)
        second[0]["id"] = 0
        with self.assertRaisesRegex(ValueError, "pagination"):
            list(pages(read))
