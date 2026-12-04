# A process that exits while another process ptraces it (ADR-0090). Three
# checks run it and read the line it prints:
# - the test of `wait_exit` in crates/quantumssh-core/src/exec.rs;
# - run_account_mode.sh;
# - the conformance case account_traced_leader, in tests/interop/cases.sh.
#
# It forks a tracer, which leaves the session, seizes this process with
# `ptrace` and prints one line: its PID, the call's result and errno. This
# process exits once the seize is done. `PR_SET_PTRACER` lets the seize
# through Yama's `ptrace_scope` 1. The tracer then sleeps until killed.
import ctypes
import os
import time

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
PTRACE_SEIZE = 0x4206
PR_SET_PTRACER = 0x59616D61

leader = os.getpid()
go_r, go_w = os.pipe()
done_r, done_w = os.pipe()
tracer = os.fork()
if tracer == 0:
    # Only the other process holds the ends it writes, so its death
    # reads as an end of file here, never as a wait without end.
    os.close(go_w)
    os.close(done_r)
    os.read(go_r, 1)
    os.setsid()
    rc = libc.ptrace(PTRACE_SEIZE, leader, None, None)
    print(os.getpid(), rc, ctypes.get_errno(), flush=True)
    os.write(done_w, b"x")
    null = os.open("/dev/null", os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(null, fd)
    time.sleep(600)
else:
    os.close(go_r)
    os.close(done_w)
    libc.prctl(PR_SET_PTRACER, tracer, 0, 0, 0)
    os.write(go_w, b"x")
    os.read(done_r, 1)
    os._exit(0)
