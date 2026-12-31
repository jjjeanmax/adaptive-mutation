"""Public docket. Emit no names, personal details, descriptions, or outcomes."""
from hashlib import sha256
from pathlib import Path
import re
from time import sleep
from urllib.request import urlopen
from unicodedata import normalize

from lxml import html

HERE = Path(__file__).resolve().parent
BASE = ('https://www.stpk.dk/afgorelser-og-domme/'
        'afgorelser-fra-sundhedsvaesenets-disciplinaernaevn/')
KNOWN = '22dnu48'


def numbers():
    line, = [s for s in (HERE/'PLAN410.md').read_text('utf8').splitlines()
             if s.startswith('26dnm24 ')]
    keys = line.split()
    if len(set(keys)) != len(keys) or len(keys) != 43 or KNOWN not in keys:
        raise ValueError('docket')
    return keys


def clean(text):
    return ' '.join(normalize('NFC', text).lower().split())


def facts(data):
    page = html.fromstring(data.decode('utf-8-sig'))
    heads = page.xpath('//div[contains(concat(" ", normalize-space(@class), " "), '
                       '" rte ")]//*[self::h2 or self::h3 or self::h4]')
    blocks = [x for x in heads if clean(x.text_content()).strip(' :') == 'sagsfremstilling']
    if len(blocks) != 1:
        return ''
    parts = []
    for sibling in blocks[0].itersiblings():
        text = clean(sibling.text_content())
        if sibling.tag in ('h1', 'h2', 'h3', 'h4', 'h5', 'h6'):
            break
        if re.search(r'begrundelse|disciplinærnævnets resultat|grundlag for kritik|'
                     r'gives (?:ikke )?kritik|nævnet finder|har lagt vægt på,? at', text):
            break
        if text:
            parts.append(text)
    return '\n'.join(parts)


def source(key):
    if not re.fullmatch('[a-z0-9]+', key):
        raise ValueError('invalid id')
    for wait in (0, 1, 3):
        sleep(wait)
        try:
            with urlopen(BASE + key + '/', timeout=25) as x:
                if not x.geturl().startswith(BASE):
                    raise ValueError('unexpected redirect')
                return facts(x.read(3_000_000))
        except OSError:
            if wait == 3:
                raise
    raise AssertionError


def load():
    for key in numbers():
        text = source(key)
        yield key, sha256(text.encode()).hexdigest(), text
        sleep(0.20)


if __name__ == '__main__':
    for number, pin, body in load():
        print(number, len(body), pin[:10], flush=True)
