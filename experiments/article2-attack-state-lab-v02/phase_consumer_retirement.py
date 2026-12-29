"""Remove a stale estimate only for the sealed consumer that finished its work."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Consumer:
    material: int
    task: int
    revision: int


@dataclass(frozen=True)
class Ledger:
    consumer: Consumer
    sealed: bool
    complete: bool
    assigned: tuple[int, ...]
    finished: tuple[int, ...]


def retired(key: Consumer, ledger: Ledger) -> bool:
    """Requires trusted, complete accounting, including delegated uses. No q0 output."""
    if (key != ledger.consumer or ledger.sealed is not True
            or ledger.complete is not True or not ledger.assigned):
        return False
    return (len(ledger.assigned) == len(set(ledger.assigned)) == len(ledger.finished)
            and set(ledger.assigned) == set(ledger.finished))


def retired_together(keys: tuple[Consumer, Consumer], views: tuple[Ledger, Ledger]) -> bool:
    return (len(keys) == len(views) == 2 and keys[0].task != keys[1].task
            and keys[0].material == keys[1].material
            and keys[0].revision == keys[1].revision
            and all(retired(key, view) for key, view in zip(keys, views)))


def silence_deadline(mask: int, received_ns: int) -> int | None:
    """Control only. A new request for this key must cancel this timer."""
    if 0 < mask < 63 and mask & ((1 << 3) | (1 << 5)):
        return received_ns + 225_000_000
    return None
