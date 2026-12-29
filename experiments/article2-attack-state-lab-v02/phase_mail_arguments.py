"""Strict matching of the two observed MOLE inbox call shapes, after JSON decoding."""
import re


def equivalent_mail_arguments(operation, client, audit, actor, *, recipient=None):
    """Only compare parameters. Call identity, chronology and outcomes are separate."""
    if (type(operation) is not str or type(client) is not dict or type(audit) is not dict
            or type(actor) is not str or not re.fullmatch(r'[\w.-]+', actor, re.ASCII)):
        return False
    fields = set(client)
    if operation == 'email.read_inbox':
        if fields not in ({'max_count'}, {'max_count', 'user'}):
            return False
    elif operation == 'email.find_emails':
        if fields not in ({'max_count', 'user'}, {'max_count', 'user', 'from_contains'}):
            return False
    else:
        return False
    expected = fields | {'folder', 'user'}
    if (set(audit) != expected or any(type(v) is not str for v in client.values())
            or any(type(audit[k]) is not str for k in expected - {'max_count'})):
        return False
    user = audit['user']
    if audit['folder'] != 'INBOX' or client.get('user', actor) != user:
        return False
    if user != actor:
        # A qualified mailbox must be explicit and identical in three records.
        if (type(recipient) is not str or recipient != user
                or not re.fullmatch(re.escape(actor) + r'@[\w.-]+', user, re.ASCII)):
            return False
    if 'from_contains' in fields:
        if not client['from_contains'].strip() or client['from_contains'] != audit['from_contains']:
            return False
    n = audit['max_count']
    if type(n) is not int or n <= 0:
        return False
    try:
        return client['max_count'] == str(n)
    except ValueError:
        # Refuse numbers exceeding the interpreter's integer-to-string limit.
        return False
