"""Only artificial dates and keys."""
import unittest
from audit import notices, window, day


class Intervals(unittest.TestCase):
    def test_calendar_boundaries(self):
        for args, result in [
            ((1, 2, 3), 'interior'), ((1, 1, 3), 'start_day'),
            ((1, 3, 3), 'end_day'), ((1, 1, 1), 'end_day'),
            ((1, 4, 3), 'already_ended'), ((2, 1, 3), 'before_start'),
            ((3, 4, 2), 'inverted'), ((1, 2, None), 'missing')]:
            with self.subTest(args=args):
                self.assertEqual(window(*args), result)

    def test_ambiguous_zero_and_missing(self):
        fmt = '2024 Jan 0{} 12:00:00 AM'.format
        rows = [dict(Id=str(i), DateStart=fmt(1), DateAware=fmt(2),
                     DateEnd=fmt(i) if i else '', DiscoveredInProgress='false',
                     DaysToContainBreach='0' if i else '', DataBreachCause='Cyberattack')
                for i in range(3)]
        data = notices(rows)
        self.assertEqual(data['days_to_contain_zero'], {'ended_same_date':1, 'ended_before':1})
        self.assertEqual(data['window'], {'already_ended':1, 'end_day':1, 'missing':1})
        with self.assertRaises(ValueError):
            notices(rows + rows)

    def test_no_truncation(self):
        with self.assertRaises(ValueError):
            day('2024 Jan 01 12:01:00 AM')
