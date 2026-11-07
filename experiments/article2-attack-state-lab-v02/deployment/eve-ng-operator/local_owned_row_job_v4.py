"""Windows local row watchdog. No VM, SSH, network or credential operation.

The newly created Python child blocks on a private stdin nonce before loading
the target script. Its process handle is assigned to a KILL_ON_JOB_CLOSE Job
Object before that nonce is sent. Timeout/error kills only this owned job;
remote-process exit proof remains the collection coordinator's responsibility.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

_NONCE_ENV = "LAB02_LOCAL_OWNED_ROW_BOOTSTRAP_NONCE"
BOOTSTRAP = r'''
import os,sys
expected=os.environ.pop('LAB02_LOCAL_OWNED_ROW_BOOTSTRAP_NONCE','')
line=sys.stdin.buffer.readline(80)
if len(expected)!=64 or line!=expected.encode('ascii')+b'\n':
    raise SystemExit(125)
del expected,line
prefix=sys.argv[1]
sys.prefix=sys.exec_prefix=prefix
# Store Python reports its activation alias even when the native image was
# invoked directly. Keep ordinary descendant launches on the native image.
sys.executable=sys.argv[2]
# Import site only AFTER setting the requested venv prefix. Direct invocation
# of the native image avoids Microsoft Store/venv activation redirectors.
import site
site.main()
import runpy
target=sys.argv[3]
sys.argv=sys.argv[3:]
sys.path.insert(0,os.path.dirname(os.path.abspath(target)))
runpy.run_path(target,run_name='__main__')
'''


class _BasicLimits(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit",ctypes.c_longlong),("PerJobUserTimeLimit",ctypes.c_longlong),
        ("LimitFlags",wintypes.DWORD),("MinimumWorkingSetSize",ctypes.c_size_t),
        ("MaximumWorkingSetSize",ctypes.c_size_t),("ActiveProcessLimit",wintypes.DWORD),
        ("Affinity",ctypes.c_size_t),("PriorityClass",wintypes.DWORD),("SchedulingClass",wintypes.DWORD)]


class _IOCounters(ctypes.Structure):
    _fields_ = [(name,ctypes.c_ulonglong)for name in ("ReadOperationCount","WriteOperationCount",
        "OtherOperationCount","ReadTransferCount","WriteTransferCount","OtherTransferCount")]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [("BasicLimitInformation",_BasicLimits),("IoInfo",_IOCounters),
        ("ProcessMemoryLimit",ctypes.c_size_t),("JobMemoryLimit",ctypes.c_size_t),
        ("PeakProcessMemoryUsed",ctypes.c_size_t),("PeakJobMemoryUsed",ctypes.c_size_t)]


class _Accounting(ctypes.Structure):
    _fields_ = [(name,ctypes.c_longlong)for name in ("TotalUserTime","TotalKernelTime",
        "ThisPeriodTotalUserTime","ThisPeriodTotalKernelTime")]+[(name,wintypes.DWORD)for name in
        ("TotalPageFaultCount","TotalProcesses","ActiveProcesses","TotalTerminatedProcesses")]


class _WindowsJob:
    def __init__(self):
        self.api=ctypes.WinDLL("kernel32",use_last_error=True)
        declarations={
            "CreateJobObjectW":([ctypes.c_void_p,wintypes.LPCWSTR],wintypes.HANDLE),
            "SetInformationJobObject":([wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD],wintypes.BOOL),
            "AssignProcessToJobObject":([wintypes.HANDLE,wintypes.HANDLE],wintypes.BOOL),
            "QueryInformationJobObject":([wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD,ctypes.c_void_p],wintypes.BOOL),
            "TerminateJobObject":([wintypes.HANDLE,wintypes.UINT],wintypes.BOOL),
            "CloseHandle":([wintypes.HANDLE],wintypes.BOOL)}
        for name,(args,result)in declarations.items():
            function=getattr(self.api,name);function.argtypes=args;function.restype=result
        self.handle=self.api.CreateJobObjectW(None,None)
        if not self.handle:raise ctypes.WinError(ctypes.get_last_error())
        limits=_ExtendedLimits();limits.BasicLimitInformation.LimitFlags=0x2000  # KILL_ON_JOB_CLOSE
        if not self.api.SetInformationJobObject(self.handle,9,ctypes.byref(limits),ctypes.sizeof(limits)):
            error=ctypes.get_last_error();self.close();raise ctypes.WinError(error)
    def assign(self,process):
        # Popen owns this exact CreateProcess handle throughout cleanup. No PID
        # lookup or reused numeric PID can select an unrelated process.
        if not self.api.AssignProcessToJobObject(self.handle,wintypes.HANDLE(int(process._handle))):
            raise ctypes.WinError(ctypes.get_last_error())
    def active(self):
        accounting=_Accounting()
        if not self.api.QueryInformationJobObject(self.handle,1,ctypes.byref(accounting),ctypes.sizeof(accounting),None):
            raise ctypes.WinError(ctypes.get_last_error())
        return accounting.ActiveProcesses
    def terminate(self):
        if not self.api.TerminateJobObject(self.handle,124):raise ctypes.WinError(ctypes.get_last_error())
    def close(self):
        if self.handle:
            handle,self.handle=self.handle,None
            if not self.api.CloseHandle(handle):raise ctypes.WinError(ctypes.get_last_error())


def run_owned_child(argv,*,timeout_seconds=360,env=None,stdout_file=None,stderr_file=None,max_output_bytes=262144):
    """Run ``[absolute_python, '-B', absolute_script, *public_args]`` once.

    No shell is involved and the environment is never logged or returned.
    The requested interpreter must match this helper's current Python env.
    Its direct native image starts isolated without site initialization; after
    assignment and the nonce barrier, site restores the requested venv prefix.
    The target's sys.executable remains the native image, not an activation alias.
    Output files are create-only. Per-stream output limits and the wall timeout
    terminate the owned job. A separate bounded five-second cleanup interval
    verifies that it is empty. ``owned_local_job_empty`` says nothing about
    remote guests: after HOLD the coordinator must resolve those separately.
    """
    if os.name!="nt":raise OSError("Windows Job Object watchdog required on this platform")
    if type(argv)is not list or len(argv)<2 or not all(type(v)is str and v and '\x00'not in v for v in argv):
        raise ValueError("public argument list required; never put secrets in argv")
    args=list(argv);python=args.pop(0)
    if args and args[0]=='-B':args.pop(0)
    if not args or args[0].startswith('-'):raise ValueError("one Python script target required")
    target=Path(args[0])
    if not Path(python).is_absolute()or not Path(python).is_file()or not target.is_absolute()or not target.is_file():
        raise ValueError("existing absolute Python and target paths required")
    if not os.path.samefile(python,sys.executable):
        raise ValueError('row interpreter must match the current reviewed Python environment')
    # Windows Store aliases and venv redirector executables can launch their
    # real interpreter through app activation outside an inherited Job. Start
    # the actual native image directly, retaining the requested venv site path.
    image=Path(sys.base_prefix)/'python.exe'
    if not image.is_file()or 'Microsoft/WindowsApps' in image.as_posix():
        raise ValueError('direct native Python image required; activation alias refused')
    if type(timeout_seconds)not in(int,float)or not 0<timeout_seconds<=7200:
        raise ValueError("bounded positive local wall timeout required")
    if type(max_output_bytes)is not int or not 1<=max_output_bytes<=1048576:raise ValueError("bounded output limit required")
    started=time.perf_counter();deadline=started+timeout_seconds
    process=job=None;assigned=released=False;timed_out=False;failure=None;status="HOLD"
    streams=[];result={};child_env=dict(os.environ if env is None else env)
    nonce=secrets.token_hex(32);child_env[_NONCE_ENV]=nonce
    try:
        for path in(stdout_file,stderr_file):
            streams.append(Path(path).open('xb')if path is not None else tempfile.TemporaryFile('w+b'))
        job=_WindowsJob()
        process=subprocess.Popen([str(image),'-I','-S','-B','-c',BOOTSTRAP,sys.prefix,str(image),*args],stdin=subprocess.PIPE,
            stdout=streams[0],stderr=streams[1],env=child_env,close_fds=True,
            creationflags=subprocess.CREATE_NO_WINDOW)
        job.assign(process);assigned=True
        if time.perf_counter()>=deadline:timed_out=True
        else:
            process.stdin.write((nonce+'\n').encode('ascii'));process.stdin.flush();process.stdin.close();released=True
            while True:
                if any(os.fstat(stream.fileno()).st_size>max_output_bytes for stream in streams):
                    failure="owned_output_limit_exceeded";break
                remaining=deadline-time.perf_counter()
                if remaining<=0:timed_out=True;break
                try:process.wait(timeout=min(.1,remaining));break
                except subprocess.TimeoutExpired:pass
        if process.poll()is None or job.active():
            if not timed_out and failure is None and process.poll()is not None:failure="owned_descendant_survived_target_exit"
            job.terminate()
        status="completed"if released and not timed_out and failure is None and process.poll()==0 else"HOLD"
    except BaseException as error:
        failure=type(error).__name__  # Never include argv, env or arbitrary exception messages.
    finally:
        child_env.clear();nonce=None
        cleanup_deadline=time.perf_counter()+5.;empty=False
        try:
            if process is None:empty=True
            elif assigned:
                if job.active():job.terminate()
                while job.active()and time.perf_counter()<cleanup_deadline:time.sleep(.01)
                empty=job.active()==0
            else:
                if process.poll()is None:process.kill()
            if process is not None:
                try:process.wait(timeout=max(.001,cleanup_deadline-time.perf_counter()))
                except subprocess.TimeoutExpired:pass
                if not assigned:empty=process.poll()is not None
                if process.stdin is not None and not process.stdin.closed:process.stdin.close()
        except BaseException as error:
            failure=failure or type(error).__name__;empty=False
        finally:
            if job is not None:
                try:job.close()  # Last-resort KILL_ON_JOB_CLOSE, never another job/process.
                except BaseException as error:failure=failure or type(error).__name__;empty=False
        try:output_sizes=[os.fstat(stream.fileno()).st_size for stream in streams]
        except BaseException as error:output_sizes=[];failure=failure or type(error).__name__
        if any(size>max_output_bytes for size in output_sizes):failure=failure or 'owned_output_limit_exceeded'
        result={"status":status if empty and failure is None else"HOLD","exit_code":None if process is None else process.poll(),
            "timed_out":timed_out,"owned_local_job_empty":empty,"elapsed_seconds":time.perf_counter()-started,
            "stdout_file":None if stdout_file is None else str(stdout_file),"stderr_file":None if stderr_file is None else str(stderr_file),
            "output_bytes":output_sizes,"assigned_before_target_release":assigned,"target_released":released,
            "failure_type":failure,"remote_owned_exit_verified_here":False}
        for stream in streams:stream.close()
    return result
