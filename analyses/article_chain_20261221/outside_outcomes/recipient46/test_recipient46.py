import json
from unittest import TestCase

from recipient46 import AMOUNT, SNAPSHOT, verify


class Recipient(TestCase):
    def setUp(self):
        self.data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))

    def test_result(self):
        self.assertEqual(verify(self.data), {
            "recipient_increase_wei": AMOUNT, "source_excess_wei": 1633136942556,
            "block_minus_reported_s": -65,
        })

    def reject(self, **updates):
        with self.assertRaises(ValueError):
            verify(self.data | updates)

    def test_success_and_block_credit_do_not_replace_tx_delta(self):
        self.reject(tx_credit=0)

    def test_one_unit_disagreement(self):
        self.reject(block_credit=AMOUNT + 1)

    def test_two_possible_targets(self):
        self.reject(matching_increases=2)
        self.reject(recipient_calls=2)

    def test_debit_cannot_be_substituted_for_credit(self):
        self.reject(tx_debit=AMOUNT, block_debit=AMOUNT)

    def test_failed_or_absent_operation(self):
        self.reject(status=0)
        self.reject(block_size=165)
