"""Read active and total counts in a fresh Windows job owned by this trial."""
import ctypes as c
from ctypes import wintypes as w
from time import perf_counter_ns as now
from phase_task_tree import Census


class Accounting(c.Structure):
    _fields_ = [('times',c.c_longlong*4),('faults',w.DWORD),('total',w.DWORD),
                ('active',w.DWORD),('limited',w.DWORD)]


kernel = c.WinDLL('kernel32', use_last_error=True)


def function(name, result, *args):
    f = getattr(kernel,name)
    f.restype, f.argtypes = result,args
    return f


H = w.HANDLE
create = function('CreateJobObjectW',H,c.c_void_p,w.LPCWSTR)
assign = function('AssignProcessToJobObject',w.BOOL,H,H)
belongs = function('IsProcessInJob',w.BOOL,H,H,c.POINTER(w.BOOL))
query = function('QueryInformationJobObject',w.BOOL,H,c.c_int,c.c_void_p,w.DWORD,c.POINTER(w.DWORD))
close = function('CloseHandle',w.BOOL,H)
wait = function('WaitForSingleObject',w.DWORD,H,w.DWORD)
exitcode = function('GetExitCodeProcess',w.BOOL,H,c.POINTER(w.DWORD))
synchronize = function('OpenProcess',H,w.DWORD,w.BOOL,w.DWORD)


def ok(value):
    if not value:
        raise c.WinError(c.get_last_error())
    return value


class Group:
    def __init__(self, process, task, token):
        self.task, self.token = task,token
        self.job = ok(create(None,None))
        try:
            ok(assign(self.job,int(process._handle)))
            self.verify(int(process._handle))
            self.initial = self.sample()
        except BaseException:
            self.close()
            raise

    def verify(self, handle):
        member = w.BOOL()
        ok(belongs(handle,self.job,c.byref(member)))
        if not member.value:
            raise ValueError('worker outside dedicated group')

    def sample(self):
        counts, size = Accounting(),w.DWORD()
        ok(query(self.job,1,c.byref(counts),c.sizeof(counts),c.byref(size)))
        if size.value != c.sizeof(counts) or counts.limited:
            raise ValueError('invalid process accounting')
        return Census(self.task,self.token,now(),counts.total,counts.active)

    def witness(self, pid, enrolled):
        # Synchronize and query only. The dedicated leaf is still in startup.
        handle = ok(synchronize(0x100000 | 0x1000,False,pid))
        try:
            self.verify(handle)
            enrolled.touch(exist_ok=False)
            if wait(handle,15000) != 0:
                raise TimeoutError('no independent exit')
            end = now()
            code = w.DWORD()
            ok(exitcode(handle,c.byref(code)))
            return end,code.value
        finally:
            ok(close(handle))

    def close(self):
        ok(close(self.job))
