"""Независимая точная сверка по минорам для пяти целочисленных показателей.

Ограничений на сами неизвестные целые числа нет. Наблюдаемые суммы
согласованы с некоторым набором значений. Никакие численные библиотеки,
приведение строк и приближённые сравнения не применяются.
"""
from functools import lru_cache
from itertools import combinations

_PAIRS = tuple(combinations(range(5), 2))
_TRIPLES = tuple(combinations(range(5), 3))
_ALL = (1 << 5) - 1


def _sequence(values, length):
    if type(values) not in (tuple, list) or len(values) != length:
        raise ValueError('Неверные тип или длина последовательности')
    return values


def _row(values):
    row = tuple(_sequence(values, 5))
    if any(type(n) is not int or not 1 <= n <= 16 for n in row):
        raise ValueError('Коэффициент должен быть целым числом от 1 до 16')
    return row


def _minor2(a, b, i, j):
    return a[i]*b[j] - a[j]*b[i]


def _minor3(a, b, c, i, j, k):
    return (a[i]*_minor2(b, c, j, k)
            - a[j]*_minor2(b, c, i, k)
            + a[k]*_minor2(b, c, i, j))


@lru_cache(maxsize=8192)
def _known(rows):
    """Пересечение наборов столбцов всех ненулевых миноров высшего порядка.

    Показатель i известен тогда и только тогда, когда удаление столбца i
    снижает ранг. Иначе он является рациональной линейной комбинацией
    остальных столбцов. Умножение на общий знаменатель даёт целочисленное
    изменение входа с ненулевой компонентой i и нулевым изменением сумм.
    """
    if len(rows) == 3:
        common = _ALL
        for i, j, k in _TRIPLES:
            if _minor3(*rows, i, j, k):
                common &= (1 << i) | (1 << j) | (1 << k)
                if not common:
                    return 0
        if common != _ALL:
            return common
    common = _ALL
    for a, b in combinations(rows, 2):
        for i, j in _PAIRS:
            if _minor2(a, b, i, j):
                common &= (1 << i) | (1 << j)
                if not common:
                    return 0
    # Если ранг равен единице, каждый из пяти столбцов ненулевой.
    # Ни один из них не является необходимым для сохранения ранга.
    return 0 if common == _ALL else common


def recover(prior, received):
    """Вернуть две полные маски однозначно восстанавливаемых позиций.

    До поступления известны две суммы, после него известны все три.
    Младший бит соответствует первой позиции.
    """
    before = tuple(_row(row) for row in _sequence(prior, 2))
    after = before + (_row(received),)
    return _known(before), _known(after)


def infer_used(baseline, changes):
    """Отметить изменение выхода хотя бы при одном из двух отклонений на 1.

    Измеряется только эффект перечисленных изменений в данной точке.
    Например, отсутствие изменения при ±1 не исключает эффекта большего шага.
    """
    if type(baseline) is not int:
        raise ValueError('Исходное значение должно быть целым числом')
    mask = 0
    for i, row in enumerate(_sequence(changes, 5)):
        lower, upper = _sequence(row, 2)
        if type(lower) is not int or type(upper) is not int:
            raise ValueError('Оба результата должны быть целыми числами')
        if lower != baseline or upper != baseline:
            mask |= 1 << i
    return mask
