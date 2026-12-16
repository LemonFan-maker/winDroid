import argparse
from collections import Counter, defaultdict, deque
from pathlib import Path


def summarize(lines, limit):
    queue = defaultdict(Counter)
    queue_lower_bound = Counter()
    peeks = Counter()
    controls = Counter()
    deferred = Counter()
    notifications = Counter()
    cm_timers = Counter()
    desktop_watch = Counter()
    desktop_done = Counter()
    folder_counts = defaultdict(lambda: deque(maxlen=limit))
    shell_activation = Counter()
    legacy_fsctl = 0
    phases = {"post", "timer", "peek", "remove"}
    for line in lines:
        fields = dict(part.split("=", 1) for part in line.split() if "=" in part)
        if "[QUEUE]" in line and fields.get("phase") in phases:
            key = tuple(fields.get(k, "?") for k in ("phase", "tid", "hwnd", "msg"))
            queue[key][fields.get("seq", "?")] += 1
            count = fields.get("n", "")
            if count.isdecimal():
                queue_lower_bound[key] = max(queue_lower_bound[key], int(count))
        elif "[PEEK]" in line:
            key = tuple(fields.get(k, "?") for k in ("tid", "source", "msg", "flags"))
            peeks[key] += 1
        elif "[FSCTL]" in line and "code" in fields:
            controls[tuple(fields.get(k, "?") for k in ("code", "status"))] += 1
        elif "[MSGDEFER]" in line:
            key = tuple(fields.get(k, "?") for k in ("tid", "target", "hwnd", "msg", "fnid", "wp", "lp"))
            deferred[key] += 1
        elif "[MSGNOTIFY]" in line:
            key = tuple(fields.get(k, "?") for k in ("tid", "hwnd", "result"))
            notifications[key] += 1
        elif "[CMTIMER]" in line:
            key = tuple(fields.get(k, "?") for k in
                ("phase", "tid", "hwnd", "id", "result", "callback"))
            cm_timers[key] += 1
        elif "[DESKTOPWATCH]" in line:
            key = tuple(fields.get(k, "?") for k in ("api", "class", "len", "filter", "tree", "status"))
            name = line.rstrip().partition(" name=")[2] or "?"
            desktop_watch[key + (name,)] += 1
        elif "[DESKTOPWATCHDONE]" in line:
            key = tuple(fields.get(k, "?") for k in ("action", "status", "bytes", "iocp"))
            desktop_done[key] += 1
        elif "[WNDPROC]" in line and fields.get("role") == "FolderView":
            value = fields.get("count", "")
            if value.isdecimal():
                history = folder_counts[(fields.get("hwnd", "?"), fields.get("phase", "?"))]
                if not history or history[-1] != value:
                    history.append(value)
        elif "[SHELLFLOW]" in line:
            detail = line.rstrip().partition(" detail=")[2] or "-"
            key = (fields.get("op", "?"), fields.get("status", "-"), detail)
            shell_activation[key] += 1
        elif "[UNIMPLEMENTED] NtFsControlFile" in line:
            legacy_fsctl += 1

    print("Observed samples only. Sequence numbers are local to each process.")
    if not (queue or peeks or deferred or notifications or cm_timers):
        print("No queue diagnostics in this log.")
    print("QUEUE: phase owner hwnd msg samples lower-bound distinct-seq top-seq hits")
    ranked = sorted(queue.items(), key=lambda item: -queue_lower_bound[item[0]])
    for key, sequences in ranked[:limit]:
        seq, hits = sequences.most_common(1)[0]
        samples = sum(sequences.values())
        print(*key, samples, max(samples, queue_lower_bound[key]), len(sequences), seq, hits)
    print("PEEK: caller source msg flags samples")
    for key, count in peeks.most_common(limit):
        print(*key, count)
    print("MSGDEFER: caller owner hwnd msg fnid wp lp samples")
    for key, count in deferred.most_common(limit):
        print(*key, count)
    print("MSGNOTIFY: caller hwnd result samples")
    for key, count in notifications.most_common(limit):
        print(*key, count)
    print("CMTIMER: phase caller hwnd id result callback samples")
    for key, count in cm_timers.most_common(limit):
        print(*key, count)
    print("FSCTL: code status samples")
    for key, count in controls.most_common(limit):
        print(*key, count)
    if legacy_fsctl:
        print(f"Legacy unimplemented FSCTL calls without a control code: {legacy_fsctl}")
    print("DESKTOPWATCH: API class bytes filter recursive status path samples")
    for key, count in desktop_watch.most_common(limit):
        print(*key, count)
    print("DESKTOPWATCHDONE: action status bytes iocp samples")
    for key, count in desktop_done.most_common(limit):
        print(*key, count)
    print("FOLDERVIEW: hwnd phase recent observed counts")
    for key, counts in sorted(folder_counts.items())[:limit]:
        print(*key, *counts)
    print("SHELLFLOW: operation status detail samples")
    for key, count in shell_activation.most_common(limit):
        print(*key, count)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("trace", type=Path)
    parser.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()
    with args.trace.open(encoding="utf-8", errors="replace") as trace:
        summarize(trace, max(args.limit, 0))


if __name__ == "__main__":
    main()
