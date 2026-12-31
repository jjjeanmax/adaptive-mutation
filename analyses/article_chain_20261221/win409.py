"""Owned, anonymous, page-file backed mappings. Only synthetic words."""
import ctypes as w
from ctypes import wintypes as t
from contextlib import contextmanager, ExitStack
from time import perf_counter_ns as now

api = w.WinDLL('kernel32', use_last_error=True)
base = w.WinDLL('kernelbase', use_last_error=True)


def bind(dll, name, args, restype):
    func = getattr(dll, name)
    func.argtypes = args
    func.restype = restype
    return func


H, P, D = t.HANDLE, t.LPVOID, t.DWORD
create = bind(api, 'CreateFileMappingW', (H, P, D, D, D, t.LPCWSTR), H)
duplicate = bind(api, 'DuplicateHandle', (H, H, H, w.POINTER(H), D, t.BOOL, D), t.BOOL)
current = bind(api, 'GetCurrentProcess', (), H)()
close = bind(api, 'CloseHandle', (H,), t.BOOL)
same = bind(base, 'CompareObjectHandles', (H, H), t.BOOL)
view = bind(api, 'MapViewOfFile', (H, D, D, D, w.c_size_t), P)
unmap = bind(api, 'UnmapViewOfFile', (P,), t.BOOL)
SIZE = w.sizeof(w.c_ulonglong)


def checked(value):
    if not value:
        raise w.WinError(w.get_last_error())
    return value


def release(func, value):
    checked(func(value))


def fresh(stack):
    handle = checked(create(H(-1), None, 4, 0, 4096, None))
    stack.callback(release, close, handle)
    return handle


def alias(stack, handle):
    output = H()
    checked(duplicate(current, handle, current, w.byref(output), 0, False, 2))
    stack.callback(release, close, output.value)
    return output.value


def mapped(stack, handle, write=False):
    address = checked(view(handle, 2 if write else 4, 0, 0, 4096))
    stack.callback(release, unmap, address)
    return address


@contextmanager
def block(rng, words):
    with ExitStack() as stack:
        source = fresh(stack)
        with ExitStack() as setup:
            address = mapped(setup, source, True)
            w.memmove(address, (w.c_ulonglong * 4)(*words), SIZE * 4)
        src = mapped(stack, source)
        refs = tuple(rng.sample([fresh(stack) for _ in words], 4))
        order = rng.sample(range(4), 4)
        aliases = dict((i, alias(stack, refs[i])) for i in order)
        handles = tuple(aliases[i] for i in range(4))
        dest = tuple(mapped(stack, h, True) for h in refs)
        reader = tuple(mapped(stack, h) for h in refs[:2])
        yield src, refs, handles, dest, reader


def clear(dest):
    for address in dest:
        w.memset(address, 0, SIZE)


def receive(reader):
    return tuple(w.c_ulonglong.from_address(p).value for p in reader)


def worker(src, ordered, inbox):
    """Single nonblocking sample. Never wait for a forecast before reading."""
    from queue import Empty
    with ExitStack() as stack:
        dest = [mapped(stack, h, True) for h in ordered[:3]]
        try:
            decision = inbox.get_nowait()
            at = now()
        except Empty:
            decision, at = None, None
        dest.append(mapped(stack, ordered[3], True))
        read = now()
        data = w.string_at(src, SIZE * 4)
        for i, address in enumerate(dest):
            w.memmove(address, data[i*SIZE:(i+1)*SIZE], SIZE)
    return decision, at, read
