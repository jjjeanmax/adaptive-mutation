"""Stage only reference labels and unlabelled anchors of the fixed 217B pairs."""
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture217b as ref


def stage(source, target, folder):
    folder.mkdir(exist_ok=False)
    cards, labels, blocked, _ = ref.collect(ref.rows(source, reference=True))
    orgs = {k[0] for k in cards}
    keys = set(cards)
    ref.check(len(keys) == 303220 and len(orgs) == 4400 and
              ref.Counter(labels.values()) == {ref.TP:62540, ref.BP:148215, ref.FP:92465}, 'opportunity')
    with gzip.open(folder/'anchors.gz', 'xt', encoding='utf8', compresslevel=1) as out:
        for k, card in cards.items():
            if labels[k] in (ref.TP, ref.BP):
                print(json.dumps([k, labels[k] == ref.TP, *card], separators=(',', ':')), file=out)
        del labels, cards
        print('Reference anchored', flush=True)
        data, _, _, other = ref.collect(ref.rows(target, reference=False),
                                        included_orgs=orgs, fillers=blocked)
        ref.check(not keys.intersection(data) and len(data) == 723548 and other == 7230
                  and len({k[0] for k in data}) == 4054, 'target')
        pairs, _, _ = ref.matched(data)
        digest = sha256()
        for pair in pairs:
            ref.update(digest, pair)
            for k in pair:
                at, _, sig, obj = data[k]
                print(json.dumps([k, None, at, None, sig, obj], separators=(',', ':')), file=out)
        ref.check(len(pairs) == 122078 and digest.hexdigest() ==
                  json.loads(ref.LOCK.read_bytes())['matching'], 'pair mismatch')
        print('Pairs verified', len(pairs), flush=True)


if __name__ == '__main__':
    stage(*map(Path, sys.argv[1:]))
