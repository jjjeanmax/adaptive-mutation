"""Reproduce the fit and final report on systems with different floating-point libraries."""
import json
import math
from pathlib import Path

from .fit import freeze
from .score import score
from .verify_registered import verify


HERE = Path(__file__).resolve().parent


def compare(expected, actual, path):
    if type(expected) != type(actual):
        raise ValueError(f'{path}: value type differs')
    if isinstance(expected, dict):
        if expected.keys() != actual.keys():
            raise ValueError(f'{path}: fields differ')
        for key in expected:
            compare(expected[key], actual[key], f'{path}.{key}')
    elif isinstance(expected, list):
        for i, (x, y) in enumerate(zip(expected, actual, strict=True)):
            compare(x, y, f'{path}[{i}]')
    elif isinstance(expected, float):
        if not math.isclose(expected, actual, rel_tol=1e-10, abs_tol=1e-12):
            raise ValueError(f'{path}: floating-point result differs')
    elif expected != actual:
        raise ValueError(f'{path}: value differs')


def reproduce():
    files = [('frozen.json', freeze), ('measured/result.json', score),
             ('measured/independent-validation.json', verify)]
    for name, run in files:
        computed = json.loads(json.dumps(run(), allow_nan=False))
        compare(json.loads((HERE / name).read_bytes()), computed, name)
    print('Reproduced both fitted heads, primary endpoints and independent TEST outputs.')


if __name__ == '__main__':
    reproduce()
