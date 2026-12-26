import unittest

from phase_request_confirmation import Support, Evidence, Results
from phase_request_series import Query,Link


def update(state,tags):
    calls = {}
    links = []
    for j,(key,next_key,base) in enumerate(tags):
        name = str(j)
        calls[name]=Evidence(Query(name,key,1,'GET'),base)
        links.append(Link(name,next_key))
    state.commit(calls,links)


class Confirmation(unittest.TestCase):
    def test_only_base_can_certify_another_read(self):
        state=Support()
        self.assertEqual(state.apply('a',63,2),Results())
        update(state,[('a','b',2)])
        self.assertEqual(state.apply('b',63,2),Results(63,2,63))
        update(state,[('b','b',63)])
        self.assertEqual(state.apply('b',63,2),Results())

    def test_known_chain_and_ambiguous_orderings(self):
        state=Support()
        update(state,[('b','c',2),('a','b',2)])
        self.assertEqual(state.apply('c',7,2),Results(7,2,2))
        self.assertEqual(state.apply('b',7,2),Results(7,7,7))
        update(state,[('c','c',2),('c','c',1)])
        self.assertEqual(state.apply('c',7,2),Results(7,7,7))

    def test_incompatible_refinement(self):
        state=Support()
        for value in (1,4,8,16,32):
            with self.assertRaises(ValueError):
                state.apply('k',value,2)


if __name__=='__main__':
    unittest.main()
