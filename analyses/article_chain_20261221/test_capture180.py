"""Input-domain parity with the original fixed-width request transport."""
from itertools import product
import unittest

from capture179t import a
from capture180 import admit


wire = a.c
HEX = '0123456789abcdef'*2
KEY = HEX[::-1]
MAX = (1 << 64)-1


def full(req=HEX, key=KEY, host=0, obj=MAX, method='GET'):
    return wire.Intake(wire.Query(req, key, obj, method), host)


class Text(str):
    pass


class Number(int):
    pass


class Group(tuple):
    pass


class IntakeChild(wire.Intake):
    pass


class QueryChild(wire.Query):
    pass


class MissingChild(wire.Missing):
    pass


class DirectAdmission(unittest.TestCase):
    def accept(self, calls):
        expected = wire.decode(wire.encode(calls))
        actual = admit(calls)
        self.assertIs(actual, calls)
        self.assertEqual(actual, expected)
        self.assertEqual(tuple(map(type, actual)), tuple(map(type, expected)))

    def reject(self, calls):
        with self.assertRaises(ValueError):
            wire.decode(wire.encode(calls))
        with self.assertRaises(ValueError):
            admit(calls)

    def test_numeric_limits_and_both_methods(self):
        numbers = (0, 1, (1 << 63)-1, 1 << 63, MAX)
        for host, obj, method in product(numbers, numbers, ('GET', 'POST')):
            self.accept((full(host=host, obj=obj, method=method),))

    def test_strict_numeric_types_and_overflow(self):
        for number in (-1, MAX+1, 1 << 1024, True, False, 0.0, Number(1), '0', None, []):
            for field in ('host', 'obj'):
                self.reject((wire.Missing(KEY, HEX), full(**{field:number})))

    def test_method_is_an_exact_string(self):
        for method in ('', 'get', 'post', 'HEAD', 'GET ', 'POST\0', Text('GET'),
                       b'GET', None, 1, ['POST']):
            self.reject((full(method=method),))

    def test_hex_key_alphabet_and_size_for_visible_and_missing(self):
        for key in ('0'*32, 'f'*32, HEX, KEY):
            self.accept((wire.Missing(key,key), full(key,key)))
        for bad in (None, 0, HEX.encode('ascii'), Text(KEY), '', HEX[:-1], HEX+'0',
                    HEX.upper(), ' ' + HEX[1:], KEY[:-1]+'\n', '0x'+HEX[2:],
                    '\0'+HEX[1:], HEX[:16]+'g'+HEX[17:], HEX[:-1]+'\u0660',
                    HEX[:-1]+'\uff46', HEX[:-1]+'\ud800'):
            for req, key in ((bad,KEY), (HEX,bad)):
                self.reject((wire.Missing(req,key),))
                self.reject((full(req,key),))

    def test_only_concrete_transport_records_and_groups(self):
        x = full()
        missing = wire.Missing(KEY, HEX)
        for calls in ([], [x], Group((x,)), None, x, missing, ()):
            self.reject(calls)
        for bad in (None, 0, {}, tuple(x), tuple(missing), IntakeChild(*x),
                    MissingChild(*missing), wire.Intake(tuple(x.query), 0),
                    wire.Intake(QueryChild(*x.query), 0), wire.Intake(None, 0)):
            self.reject((x, bad, missing))

    def test_mixed_groups_repeat_keys_and_preserve_order(self):
        # Uniqueness and lineage checks are done by the downstream observer.
        x = full()
        y = wire.Missing(KEY, HEX)
        z = full(KEY, HEX, MAX, 0, 'POST')
        for seq in product((x,y,z), repeat=3):
            self.accept(seq)

    def test_group_capacity_and_validation_of_last_record(self):
        self.assertEqual(wire.WIDTH, 4096)
        group = (full(), wire.Missing(KEY, HEX))*2048
        self.accept(group)
        self.reject(group+(full(),))
        self.reject(group[:-1]+(wire.Missing(KEY,HEX[:-1]),))


if __name__ == '__main__':
    unittest.main()
