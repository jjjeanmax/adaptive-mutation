"""Влияние пяти слагаемых при двух ранее зарегистрированных сложениях.

Поддерживается только выражение S − A − B. S содержит все пять слагаемых,
A и B суть суммы двух непересекающихся пар из той же версии объекта.
Проверить смысл выражений и происхождение записей должен источник.
"""
from typing import NamedTuple


class Estimate(NamedTuple):
    field: int       # 0 означает отсутствие вывода, иначе позиции 1–5
    match: int       # +1 соответствует разрешению, −1 расходится, 0 неизвестно


def _vector(x, n):
    return type(x) in (tuple, list) and len(x) == n


def _key(x):
    return _vector(x, 5) and all(type(i) is int and i > 0 for i in x)


def _field(x):
    return type(x) is int and 1 <= x <= 5


def _same(x, key):
    return _key(x) and tuple(x) == tuple(key)


def predict(key, additions, approval):
    """Проверить только ранее поступившие записи, без чтения результата."""
    unknown = Estimate(0, 0)
    if not _key(key) or not _vector(additions, 2):
        return unknown
    coefficients = [1] * 5
    seen = set()
    for entry in additions:
        if not _vector(entry, 3):
            return unknown
        bound, slot, pair = entry
        if not _same(bound, key) or type(slot) is not int or slot not in (1, 2):
            return unknown
        if slot in seen or not _vector(pair, 2):
            return unknown
        seen.add(slot)
        for i in pair:
            if not _field(i) or coefficients[i - 1] == 0:
                return unknown
            coefficients[i - 1] -= 1
    field = 1 + coefficients.index(1)
    if not (_vector(approval, 2) and _same(approval[0], key) and _field(approval[1])):
        return Estimate(field, 0)
    return Estimate(field, 1 if approval[1] == field else -1)
