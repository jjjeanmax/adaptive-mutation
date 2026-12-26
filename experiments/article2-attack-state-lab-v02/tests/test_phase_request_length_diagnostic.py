"""Engineering diagnostics only. No requests leave this process."""
import http.client
from io import BytesIO
import json
import unittest

from phase_request_length_diagnostic import resolve
from phase_request_status_pair import Completed

A = Completed(('s','job',1),'op','a','b',200,10)
B = A._replace(code=401,arrived=12)
TABLE = {('GET',15):200,('GET',25):401,('POST',25):200}


def pick(a=A,b=B,size=25,cutoff=13,method='GET',veto=False,table=TABLE):
    return resolve(a,b,cutoff,method,size,table,veto=veto)


class LengthTests(unittest.TestCase):
    def test_timing_and_identity_before_size(self):
        for cutoff in (11,12,True,None):
            self.assertIsNone(pick(cutoff=cutoff))
        for change in (dict(before='x'),dict(after='c'),dict(request='prev'),
                       dict(scope=('s','job',2)),dict(scope=('s','other',1)),
                       dict(scope=('t','job',1)),dict(code=True),dict(arrived=-1)):
            self.assertIsNone(pick(b=B._replace(**change)))
        for x in (None,False,tuple(B)):
            self.assertIsNone(pick(b=x))
            self.assertIsNone(pick(a=x))

    def test_method_and_sides(self):
        self.assertEqual(pick(),401)
        self.assertEqual(pick(B,A),401)
        self.assertEqual(pick(B,A,15),200)
        self.assertEqual(pick(method='POST'),200)
        self.assertIsNone(pick(method='OTHER'))
        self.assertIsNone(pick(veto=1))
        self.assertIsNone(pick(table={('GET',25):404}))

    def test_unknown_length_does_not_break_tie(self):
        for n in (False,True,None,-5,25.0,'25',999):
            self.assertIsNone(pick(size=n))
            self.assertEqual(pick(A,A,n,veto=True),200)
        for val in (True,200.0,99,600):
            self.assertIsNone(pick(table={('GET',25):val}))

    def test_veto(self):
        self.assertIsNone(pick(A,A,25,veto=True))
        self.assertEqual(pick(A,A,25),200)
        self.assertEqual(pick(B,B,25,veto=True),401)
        self.assertEqual(pick(B,B,25),401)

    def test_equal_actual_lengths_cannot_resolve_a_single_wrong_code(self):
        # Fully formed in-memory examples with different statuses and JSON.
        class Example:
            def __init__(self,status,body):
                self.data = (b'HTTP/1.1 '+status+b'\r\nContent-Type: application/json\r\n'
                             b'Content-Length: 25\r\n\r\n'+body)

            def makefile(self,*args):
                return BytesIO(self.data)

        rows = []
        for example in (Example(b'200 OK',b'{"versions":[1,2,3]}'.ljust(25)),
                        Example(b'401 Unauthorized',b'{"message":"unavailable"}')):
            response = http.client.HTTPResponse(example)
            response.begin()
            payload = response.read()
            self.assertIsInstance(json.loads(payload),dict)
            rows.append((response.status,len(payload)))
        self.assertEqual(rows,[(200,25),(401,25)])
        # Exactly one status can be wrong in either world. The same observed
        # triple forces the same choice, including for the valid 200 reply.
        self.assertEqual([pick(A,B,n) for _,n in rows],[401,401])
        self.assertNotEqual(pick(A,B,rows[0][1]),rows[0][0])
