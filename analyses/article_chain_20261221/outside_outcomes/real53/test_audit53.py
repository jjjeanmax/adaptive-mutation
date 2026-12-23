import unittest

from audit53 import audit, load


class AuditTest(unittest.TestCase):
    def test_commands(self):
        results = audit(load())
        self.assertEqual([(r["merge_by_bot"], r["stop_to_ack_s"], r["ack_to_merge_s"],
                           r["same_head"], r["repeated_requests"])
                          for r in (results[75922], results[85733])],
                         [(False, 55, 197, False, 0), (True, 63, 132122, False, 4)])

    def test_different_revisions_and_times(self):
        results = audit(load())
        self.assertEqual(results[83873], dict(note_minus_event_s=474, same_final_head=False,
                                              reopened_after_s=31449, same_reopened_head=True))
        self.assertEqual(results[86219], dict(note_minus_event_s=2, same_final_head=True,
                                              api_minus_event_s=3))

    def test_edited_after_merge(self):
        data = load()
        data["commands"][-1][3] = data["pulls"][1][1]
        with self.assertRaises(ValueError):
            audit(data)

    def test_wrong_ack(self):
        data = load()
        data["commands"][2][5] = data["commands"][4][1]
        with self.assertRaises(ValueError):
            audit(data)

    def test_reopening_other_revision(self):
        data = load()
        data["mirror"][1][4] = data["mirror"][2][4]
        self.assertFalse(audit(data)[83873]["same_reopened_head"])

    def test_bot_is_not_the_revoker(self):
        data = load()
        data["mirror"][1][3] = 1
        with self.assertRaises(ValueError):
            audit(data)
