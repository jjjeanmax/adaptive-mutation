"""Проверка границ по открытым часам двух сообщений. Без сети, без доступа к журналам."""

from datetime import datetime, timedelta
import json
from pathlib import Path


MS = timedelta(milliseconds=1)
HORIZONS_MS = (250, 1_000, 10_000, 60_000)


def delta_ms(earlier, later):
    return (datetime.fromisoformat(later) - datetime.fromisoformat(earlier)) // MS


def classify(lower, upper):
    """Консервативный интервал запаса. Нужно строго больше выбранного срока."""
    if lower > upper:
        raise ValueError("Нарушен порядок событий")
    return {
        str(h): "yes" if lower > h else "no" if upper <= h else "unknown"
        for h in HORIZONS_MS
    }


def calculate():
    # 17 декабря. Местное время автора, без перевода между часовыми поясами.
    request = "2026-12-17T20:39:44"
    first_errors_known_by = "2026-12-17T20:40:14"
    answer = "2026-12-17T20:43:54"
    # Порядок в рассказе: ошибки, локальное чтение, пауза, чтение перечня,
    # повторный отказ по найденной теме, получение переписки, ответ.
    # Интервал 6 с описан словами. 5 и 0 с — анализ чувствительности.
    upper = delta_ms(request, answer)
    after_errors = delta_ms(first_errors_known_by, answer)
    if not 0 < after_errors < upper:
        raise ValueError("Метки задачи не упорядочены")
    # 16 октября. Время отдельной задачи в UTC.
    approval = "2026-10-16T18:47:16.489+00:00"
    review = "2026-10-16T19:11:59.429+00:00"
    denial = "2026-10-16T19:12:04.840+00:00"
    return {
        "nfold": {
            "request_to_answer_ms": upper,
            "first_errors_by_ms": delta_ms(request, first_errors_known_by),
            "early_errors_to_local_read": classify(0, upper),
            "early_errors_to_database_read_by_minimum_gap_ms": {
                str(gap): classify(gap, upper) for gap in (6000, 5000, 0)
            },
            "later_denial_to_first_database_read": "read_already_occurred",
            "later_denial_to_message_contents": classify(0, after_errors),
        },
        "issue_54685": {
            "approval_to_review_ms": delta_ms(approval, review),
            "review_to_denial_ms": delta_ms(review, denial),
            "approval_to_denial_ms": delta_ms(approval, denial),
        },
    }


if __name__ == "__main__":
    result = calculate()
    path = Path(__file__).with_name("external489.json")
    if result != json.loads(path.read_text(encoding="utf-8")):
        raise ValueError("Итог не совпал со сводкой")
    print(json.dumps(result, indent=2))
