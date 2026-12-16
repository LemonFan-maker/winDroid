from pathlib import Path
from sys import argv


def verify(lines):
    immediate = set()
    retry = set()
    armed = set()
    replay = set()
    for line in lines:
        fields = dict(part.split("=", 1) for part in line.split() if "=" in part)
        key = (fields.get("tid"), fields.get("hwnd"))
        if not all(key):
            continue
        if "[MSGNOTIFY]" in line:
            outcome = (fields.get("result"), fields.get("retry"))
            if outcome == ("1", "0"):
                immediate.add(key)
            if outcome == ("2", "1") and key in immediate:
                retry.add(key)
        elif "[CMTIMER]" in line and fields.get("phase") == "arm" and key in retry:
            armed.add(key)
        elif "[QUEUE]" in line and fields.get("phase") == "post":
            if fields.get("msg") == "0x60" and fields.get("wp") == "0x7":
                replay.add(key)
    if not armed:
        raise SystemExit("[FAIL] No first dispatch, reentrant retry, and timer arm on the same window")
    if retry & replay:
        raise SystemExit("[FAIL] Reentrant dispatch was still posted to its own queue")
    print(f"[PASS] Observed scoped retries yielding to real timers on {len(armed)} window(s)")
    print("[PASS] No sampled /7 posts for those windows")


with Path(argv[1]).open(encoding="utf-8", errors="replace") as trace:
    verify(trace)
