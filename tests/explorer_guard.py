import os
import signal
import subprocess
import sys
import time
from pathlib import Path

marker = Path(sys.argv[1])
limit = float(sys.argv[2])
stop = 0


def interrupt(sig, _frame):
    global stop
    stop = sig


signal.signal(signal.SIGCHLD, signal.SIG_DFL)
signal.signal(signal.SIGINT, interrupt)
signal.signal(signal.SIGTERM, interrupt)


def run():
    child = None
    try:
        if stop or not marker.exists():
            return 128 + stop if stop else 0
        child = subprocess.Popen(sys.argv[3:], stdin=subprocess.DEVNULL, start_new_session=True)
        deadline = time.monotonic() + limit
        while not stop and marker.exists():
            status = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
            if status:
                return status.si_status if status.si_code == os.CLD_EXITED else 128 + status.si_status
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return 124
            time.sleep(min(.05, remaining))
        return 128 + stop if stop else 0
    finally:
        if child:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
        marker.unlink(missing_ok=True)


sys.exit(run())
