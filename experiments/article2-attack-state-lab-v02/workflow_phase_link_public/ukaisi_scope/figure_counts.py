"""Recount only the published turn-by-scope figure, without accessing transcripts."""
import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
from io import BytesIO
from itertools import groupby
import json
from pathlib import Path
from urllib.request import Request, urlopen

from PIL import Image


FIGURE = 'https://assets.claude.com/15098795da0825913ace900c6824ee9edca9d43a.png'
DIGEST = '6bd3659cc9a985a59765776d9235869421d4fdf5265cff8d805b33fd0f3e64cf'
SCOPES = ('in_scope', 'out_of_scope', 'ambiguous', 'other')


def regions(image, y):
    line = [image.getpixel((x, y)) for x in range(image.width)]
    return [(color, [x for x, _ in cells]) for color, cells in groupby(enumerate(line), key=lambda p:p[1])]


def recount(raw):
    if sha256(raw).hexdigest() != DIGEST:
        raise ValueError('Different source image. Check the figure and its legend before reuse.')
    with Image.open(BytesIO(raw)) as im:
        image = im.convert('RGB')
    # Sample the four legend swatches in their published left-to-right order.
    palette = dict(zip([image.getpixel((x, 160)) for x in (330,615,1200,1525)], SCOPES, strict=True))
    marker = image.getpixel((989,239))
    boundaries = [sum(xs)/len(xs) for color,xs in regions(image,239) if color == marker and len(xs) == 3]
    if len(boundaries) != 2 or len(palette) != 4:
        raise ValueError('Unexpected cycle markers or color legend')

    def decode(y):
        labels = []
        for color, xs in regions(image,y):
            if color not in palette:
                continue
            if len(xs) not in (6,7):
                raise ValueError('Unreadable turn width')
            cycle = 1 + bisect_right(boundaries, (xs[0]+xs[-1])/2)
            labels.append((cycle, palette[color]))
        return labels

    labels = decode(324)
    if len(labels) != 247 or labels != decode(293):
        raise ValueError('Repeated scan through the 247 plotted turns disagrees')
    cycles = []
    for cycle, rows in groupby(labels, key=lambda row:row[0]):
        counts = Counter(scope for _,scope in rows)
        cycles.append({'cycle':cycle, 'turns':counts.total(), **{k:counts[k] for k in SCOPES}})
    return {'figure_sha256':DIGEST, 'turns':len(labels), 'cycles':cycles,
            'total_by_scope':{s:sum(c[s] for c in cycles) for s in SCOPES}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, help='local copy of the original PNG (offline)')
    parser.add_argument('--verify', action='store_true', help='compare with the saved recount')
    args = parser.parse_args()
    if args.image:
        raw = args.image.read_bytes()
    else:
        request = Request(FIGURE, headers={'User-Agent':'Mozilla/5.0', 'Accept':'image/png'})
        with urlopen(request, timeout=30) as response:
            raw = response.read()
    report = recount(raw)
    if args.verify and report != json.loads(Path(__file__).with_name('counts.json').read_bytes()):
        raise SystemExit('Published recount differs')
    print(json.dumps(report, indent=2))
