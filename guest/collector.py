"""
collector.py  -  runs INSIDE the VM.

Job: run ONE sample, record what it does with Procmon, and save the evidence
in C:\\out. It decides nothing (no process tree, no verdict): the analyzer
does that later, on the host PC.

Usage (inside the VM):
    python C:\\tools\\collector.py C:\\sample\\rename30.exe
    python C:\\tools\\collector.py C:\\sample\\rename30.exe --limit 60 --stdin-lines 20 --args a b

Output in C:\\out:
    trace.csv  what Procmon recorded
    meta.json  root PID, times, timed_out, files before/after, notes

Standard library only: the VM has no network, so nothing can be installed.
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime

# ---------------------------------------------------------------- settings
PROCMON = r"C:\tools\Procmon64.exe"
DEFAULT_OUT = r"C:\out"
DEFAULT_TEST_DIR = r"C:\tests"
DEFAULT_LIMIT = 60          # seconds the sample may run before we stop it
POLL_SECONDS = 0.5          # pause between two looks at the process list
VERSION = "1"


LOG_PATH = None     # set in main(): progress.log in the output folder


def log(message):
    """Progress line. Printed (the pilot sees it through guestcontrol) AND appended to
    progress.log, so if the run hangs we can still read how far it got."""
    print("[collector] " + message, flush=True)
    if LOG_PATH:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write("%s %s\n" % (now_iso(), message))
        except OSError:
            pass


def now_iso():
    """Current time as text, with milliseconds (goes into meta.json)."""
    return datetime.now().isoformat(timespec="milliseconds")


# ---------------------------------------------------------------- 1. folders
def reset_out(out_dir):
    """Empty the output folder (or create it). Old traces are huge: never keep them."""
    if os.path.isdir(out_dir):
        for name in os.listdir(out_dir):
            path = os.path.join(out_dir, name)
            if os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                try:
                    os.remove(path)
                except OSError:
                    pass
    else:
        os.makedirs(out_dir)


def seed_files(folder, count):
    """Create `count` small fake files so a sample has something to work on."""
    os.makedirs(folder, exist_ok=True)
    for i in range(count):
        with open(os.path.join(folder, "seed_%02d.txt" % i), "w") as f:
            f.write("seed data %d" % i)


def snapshot_dir(folder):
    """Return {relative path: sha256 hash} for every file under `folder`.
    The hash changes if the content changes, so before/after shows what moved."""
    result = {}
    if not os.path.isdir(folder):
        return result
    for root, _dirs, files in os.walk(folder):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, folder)
            try:
                h = hashlib.sha256()
                with open(full, "rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        h.update(chunk)
                result[rel] = h.hexdigest()
            except OSError as e:
                result[rel] = "ERROR: %s" % e
    return result


# ---------------------------------------------------------------- 2. Procmon
def start_procmon(pml_path):
    """Start recording into pml_path. Popen does NOT wait for the end
    (Procmon never ends by itself), so the script can go on."""
    return subprocess.Popen(
        [PROCMON, "/AcceptEula", "/Quiet", "/Minimized", "/BackingFile", pml_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_procmon_ready():
    """Wait until Procmon is recording. Returns the method used (goes into meta.json).
    If the /WaitForIdle option fails, fall back to a fixed pause."""
    try:
        subprocess.run([PROCMON, "/AcceptEula", "/WaitForIdle"],
                       timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)
        return "WaitForIdle"
    except (subprocess.TimeoutExpired, OSError):
        time.sleep(15)
        return "sleep15"


def stop_procmon(procmon_proc):
    """Ask Procmon to stop and save, then wait for it to exit. Returns True if clean."""
    clean = True
    try:
        subprocess.run([PROCMON, "/AcceptEula", "/Terminate"],
                       timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, OSError):
        clean = False
    try:
        procmon_proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        procmon_proc.kill()
        clean = False
    return clean


def export_csv(pml_path, csv_path, timeout=600):
    """Convert the Procmon trace (.pml) to CSV. Returns True if a non-empty CSV exists."""
    proc = subprocess.Popen(
        [PROCMON, "/AcceptEula", "/OpenLog", pml_path, "/SaveAs", csv_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
    return os.path.isfile(csv_path) and os.path.getsize(csv_path) > 0


# ---------------------------------------------------------------- 3. the sample
def feed_stdin(proc, lines, text):
    """Type into the sample's keyboard input in the background: one line (`text` + Enter)
    every half second, `lines` times, then close the input. A program waiting for
    input() gets an answer instead of hanging; one that ignores it is not disturbed."""
    try:
        for _ in range(lines):
            if proc.poll() is not None:
                break
            proc.stdin.write(text + "\n")
            proc.stdin.flush()
            time.sleep(0.5)
    except (OSError, ValueError):
        pass
    finally:
        try:
            proc.stdin.close()
        except (OSError, ValueError):
            pass


def run_sample(exe_path, sample_args, stdin_lines=0, stdin_text=""):
    """Start the sample. Its .pid is the ROOT of the tree (not its launcher)."""
    proc = subprocess.Popen(
        [exe_path] + list(sample_args),
        cwd=os.path.dirname(os.path.abspath(exe_path)),
        stdin=subprocess.PIPE if stdin_lines > 0 else subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
    if stdin_lines > 0:
        threading.Thread(target=feed_stdin, args=(proc, stdin_lines, stdin_text), daemon=True).start()
    return proc


def get_process_table_native():
    """{pid: parent pid} straight from the Windows API (a ToolHelp snapshot).
    Fast and needs no PowerShell, so it keeps working when the VM is busy."""
    import ctypes
    from ctypes import wintypes

    class ENTRY(ctypes.Structure):       # PROCESSENTRY32W
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ENTRY)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ENTRY)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    snapshot = kernel32.CreateToolhelp32Snapshot(0x2, 0)          # TH32CS_SNAPPROCESS
    if not snapshot or snapshot == ctypes.c_void_p(-1).value:
        return None
    table = {}
    try:
        entry = ENTRY()
        entry.dwSize = ctypes.sizeof(ENTRY)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            table[entry.th32ProcessID] = entry.th32ParentProcessID
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return table or None


def get_process_table_powershell():
    """Same table through PowerShell (slower; used only if the Windows API call fails)."""
    command = ("Get-CimInstance Win32_Process | "
               "Select-Object ProcessId,ParentProcessId | ConvertTo-Csv -NoTypeInformation")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", command],
                             capture_output=True, text=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if out.returncode != 0:
        return None
    table = {}
    for row in csv.DictReader(out.stdout.splitlines()):
        try:
            table[int(row["ProcessId"])] = int(row["ParentProcessId"])
        except (KeyError, ValueError, TypeError):
            continue
    return table or None


def get_process_table():
    """Return {pid: parent pid} for every running process, or None if both ways fail."""
    try:
        table = get_process_table_native()
        if table:
            return table
    except Exception:           # not Windows, or the API call failed
        pass
    return get_process_table_powershell()


def kill_family(root_pid, family):
    """Stop the sample and everything it started. Used only on timeout."""
    def taskkill(*args):
        try:
            subprocess.run(["taskkill", "/F"] + list(args),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        except (subprocess.TimeoutExpired, OSError):
            pass
    taskkill("/T", "/PID", str(root_pid))        # the root and its current children
    for pid in family:                           # then each known member one by one
        taskkill("/PID", str(pid))


def wait_tree_or_timeout(sample, limit_seconds, grace_seconds=3.0):
    """Wait until the whole family has ended, or the time limit is hit.
    The 'family' is the root plus every process started by a member (even if the
    parent has already exited: a child can outlive its parent).
    Returns (timed_out, family_pids, notes)."""
    root = sample.pid
    family = {root}
    notes = []
    start = time.monotonic()
    while True:
        table = get_process_table()
        if table is None:
            if "process table unavailable" not in notes:
                notes.append("process table unavailable: only the root is watched")
            others_alive = False
        else:
            grew = True
            while grew:                      # a child can be listed before its parent
                grew = False
                for pid, parent in table.items():
                    if parent in family and pid not in family:
                        family.add(pid)
                        grew = True
            others_alive = any(pid in table for pid in family if pid != root)
        root_alive = sample.poll() is None
        if not root_alive and not others_alive:
            if grace_seconds > 0:        # look once more: a late child must not be missed
                time.sleep(grace_seconds)
                grace_seconds = 0
                continue
            return False, family, notes
        if time.monotonic() - start >= limit_seconds:
            kill_family(root, family)
            return True, family, notes
        time.sleep(POLL_SECONDS)


def start_background(path):
    """Start a second program NEXT TO the sample, not inside its tree (its parent is this
    collector). Used to test that actions of an outside process are not blamed on the sample."""
    return subprocess.Popen([path], cwd=os.path.dirname(os.path.abspath(path)),
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_background(proc):
    """End the background program (and what it started) if it is still running."""
    if proc is not None and proc.poll() is None:
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()


def collect_truth(truth_dir, out_dir):
    """Merge the *.jsonl files a test sample wrote (what each process REALLY did) into
    one file, truth.jsonl, tagged with the scenario name. Returns the number of lines."""
    count = 0
    target = os.path.join(out_dir, "truth.jsonl")
    with open(target, "w", encoding="utf-8") as out:
        for name in sorted(os.listdir(truth_dir)) if os.path.isdir(truth_dir) else []:
            if not name.endswith(".jsonl"):
                continue
            with open(os.path.join(truth_dir, name), encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        item = json.loads(line)
                    except ValueError:
                        continue
                    item["scenario"] = name[:-len(".jsonl")]
                    out.write(json.dumps(item, ensure_ascii=False) + "\n")
                    count += 1
    return count


# ---------------------------------------------------------------- 4. metadata
def write_meta(path, data):
    """Save the metadata dictionary as JSON."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------- main
def parse_args():
    parser = argparse.ArgumentParser(description="Run one sample and record it with Procmon.")
    parser.add_argument("sample", help="path of the .exe to analyze")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help="time limit in seconds")
    parser.add_argument("--test-dir", default=DEFAULT_TEST_DIR, help="folder the sample works on")
    parser.add_argument("--out", default=DEFAULT_OUT, help="output folder")
    parser.add_argument("--seed", type=int, default=0, help="number of fake files to create first")
    parser.add_argument("--keep-pml", action="store_true", help="keep the big .pml trace")
    parser.add_argument("--stdin-lines", type=int, default=20,
                        help="lines of keyboard input fed to the sample (0 = none)")
    parser.add_argument("--stdin-text", default="", help="text of each input line (default: just Enter)")
    parser.add_argument("--runs", type=int, default=1,
                        help="launch the sample this many times in the same recording (default 1)")
    parser.add_argument("--background", default="", help="a second program to start next to the sample")
    parser.add_argument("--truth-dir", default="", help="folder of ground-truth .jsonl files written by test samples")
    parser.add_argument("--grace", type=float, default=3.0, help="seconds to look again before ending the wait")
    parser.add_argument("--args", nargs=argparse.REMAINDER, default=[],
                        help="arguments for the sample: must be the LAST option")
    return parser.parse_args()


def main():
    args = parse_args()
    out_dir = args.out
    pml = os.path.join(out_dir, "trace.pml")
    csv_path = os.path.join(out_dir, "trace.csv")
    meta_path = os.path.join(out_dir, "meta.json")

    if not os.path.isfile(args.sample):
        log("sample not found: " + args.sample)
        return 2

    meta = {
        "collector_version": VERSION,
        "sample": args.sample,
        "sample_args": args.args,
        "out_dir": out_dir,
        "stdin_lines": args.stdin_lines,
        "truth_dir": args.truth_dir or None,
        "background": args.background or None,
        "background_pid": None,
        "limit_seconds": args.limit,
        "test_dir": args.test_dir,
        "root_pid": None,
        "root_pids": [],
        "family_pids": [],
        "started_at": None,
        "ended_at": None,
        "elapsed_seconds": None,
        "timed_out": None,
        "procmon_ready_method": None,
        "csv_ok": False,
        "files_before": {},
        "files_after": {},
        "notes": [],
    }

    log("1/8 clean output folder")
    reset_out(out_dir)
    global LOG_PATH
    LOG_PATH = os.path.join(out_dir, "progress.log")
    log("started: sample=%s limit=%d s" % (args.sample, args.limit))

    log("2/8 files before")
    os.makedirs(args.test_dir, exist_ok=True)
    if args.seed > 0:
        seed_files(args.test_dir, args.seed)
    meta["files_before"] = snapshot_dir(args.test_dir)

    log("3/8 start Procmon")
    procmon = start_procmon(pml)
    background = None
    try:
        log("4/8 wait until Procmon is ready")
        meta["procmon_ready_method"] = wait_procmon_ready()
        log("Procmon ready (%s)" % meta["procmon_ready_method"])

        log("5/8 run the sample")
        if args.background:
            background = start_background(args.background)
            meta["background_pid"] = background.pid
            log("background program started: pid %d" % background.pid)
        meta["started_at"] = now_iso()
        t0 = time.monotonic()
        timed_out, family, root_pids = False, set(), []
        for launch in range(1, max(1, args.runs) + 1):
            # --runs 2: a sample that acts only on its SECOND launch shows nothing the first time.
            # Both launches are recorded in the same trace; the analyzer attributes the later
            # launches to the sample because they run the same program.
            sample = run_sample(args.sample, args.args, args.stdin_lines, args.stdin_text)
            root_pids.append(sample.pid)
            if launch == 1:
                meta["root_pid"] = sample.pid
            log("sample started (launch %d of %d), root pid %d" % (launch, args.runs, sample.pid))
            log("6/8 wait for the end or the time limit (%d s)" % args.limit)
            one_timed_out, one_family, notes = wait_tree_or_timeout(sample, args.limit, args.grace)
            timed_out = timed_out or one_timed_out
            family |= one_family
            meta["notes"].extend(n for n in notes if n not in meta["notes"])
        meta["timed_out"] = timed_out
        meta["family_pids"] = sorted(family)
        meta["root_pids"] = root_pids
        meta["elapsed_seconds"] = round(time.monotonic() - t0, 3)
        meta["ended_at"] = now_iso()
        log("sample finished or stopped: timed_out=%s after %.1f s" % (timed_out, meta["elapsed_seconds"]))
    finally:
        # Always stop Procmon, even after an error: a forgotten recording fills the disk.
        stop_background(background)
        log("7/8 stop Procmon")
        if not stop_procmon(procmon):
            meta["notes"].append("Procmon did not stop cleanly")

    meta["files_after"] = snapshot_dir(args.test_dir)
    if args.truth_dir:
        log("ground truth lines collected: %d" % collect_truth(args.truth_dir, out_dir))

    log("8/8 export the trace to CSV (can take a while)")
    log("Procmon stopped; exporting")
    meta["csv_ok"] = export_csv(pml, csv_path)
    log("export finished: csv_ok=%s" % meta["csv_ok"])
    if meta["csv_ok"] and not args.keep_pml and os.path.isfile(pml):
        try:
            os.remove(pml)
        except OSError:
            meta["notes"].append("could not delete trace.pml")
    if not meta["csv_ok"]:
        meta["notes"].append("CSV export failed: trace.pml kept")

    write_meta(meta_path, meta)
    log("done: timed_out=%s root_pid=%s csv_ok=%s" %
        (meta["timed_out"], meta["root_pid"], meta["csv_ok"]))
    return 0 if meta["csv_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
