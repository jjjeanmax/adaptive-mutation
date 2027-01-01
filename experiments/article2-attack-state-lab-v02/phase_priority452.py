"""Direct pre-read projection for the narrow two-priority contract of 452C."""
from phase_recipient452 import OLD, FRESH, UNKNOWN, decide


def project(row):
    """Treat ties and values outside the receiving program's domain as unknown."""
    if row is None:
        return UNKNOWN
    if type(row) is not tuple or len(row)!=2:
        raise ValueError("two priorities required")
    mask = 0
    for priority in row:
        if type(priority) is not int or priority not in (0, 2):
            return UNKNOWN
        mask |= FRESH if priority < 1 else OLD
    return mask


def issue(db, column, view, *, available, exclusive):
    """Read both branch priorities for this receiver within its write transaction."""
    if type(available) is not bool or view not in ('old', 'checked', 'live'):
        raise ValueError("unknown source")
    if not db.in_transaction:
        raise ValueError("receiver transaction required")
    if not available:
        return decide(column, UNKNOWN, None, 1, exclusive=exclusive)
    if view == 'live':
        (a,b,epoch), = db.execute('select even_priority,odd_priority,epoch from stock')
        current = epoch
    else:
        (a,b,epoch), = db.execute('select a,b,epoch from earlier')
        current = epoch
        if view == 'checked':
            (current,), = db.execute('select epoch from stock')
    return decide(column, project((a,b)), epoch, current, exclusive=exclusive)
