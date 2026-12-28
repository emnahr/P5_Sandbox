"""
pilot.py  -  runs on the HOST PC (not in the VM).

Job: drive the VM from start to finish for ONE sample, then bring the evidence back.

    1. power off the VM if it is on, restore the clean snapshot
    2. start the VM and wait until the guest answers
    3. copy collector.py and the sample into the VM
    4. run collector.py inside the VM (it records the sample with Procmon)
    5. copy trace.csv and meta.json back to this PC
    6. power the VM off (always, even after an error)

It decides nothing about the sample: the analyzer reads the evidence later.

Usage:
    python pilot.py C:\\path\\to\\sample.exe
    python pilot.py C:\\path\\to\\sample.exe --limit 30 --no-poweroff

Settings live in config.json (same folder). Standard library only.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime


class PilotError(Exception):
    """Something went wrong in a step. The message says which one."""


# ------------------------------------------------------------ small helpers
def load_config(path):
    """Read config.json. Relative paths inside it are relative to the config file."""
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    base = os.path.dirname(os.path.abspath(path))
    cfg.setdefault("analyzer_dir", "../analyzer")
    for key in ("collector_local_path", "results_dir", "analyzer_dir"):
        cfg[key] = os.path.normpath(os.path.join(base, cfg[key]))
    return cfg


class Logger:
    """Prints each message and also writes it to a log file next to the results."""
    def __init__(self):
        self.path = None

    def __call__(self, message):
        line = "[%s] %s" % (datetime.now().strftime("%H:%M:%S"), message)
        print(line, flush=True)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")


log = Logger()


def vbm(cfg, *args, timeout=120):
    """Run one VBoxManage command. Returns the finished process (returncode, stdout, stderr)."""
    command = [cfg["vboxmanage"]] + [str(a) for a in args]
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise PilotError("VBoxManage timed out after %d s: %s" % (timeout, " ".join(args[:3])))
    except OSError as e:
        raise PilotError("cannot run VBoxManage (%s): check 'vboxmanage' in config.json" % e)


def short(text, limit=300):
    """Trim a long error text for the log."""
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit] + " ..."


# ------------------------------------------------------------ VM state
def vm_state(cfg):
    """Return the VM state as text: 'running', 'poweroff', 'saved', 'aborted', ..."""
    result = vbm(cfg, "showvminfo", cfg["vm_name"], "--machinereadable")
    if result.returncode != 0:
        raise PilotError("cannot read the VM state: " + short(result.stderr))
    for line in result.stdout.splitlines():
        if line.startswith("VMState="):
            return line.split("=", 1)[1].strip().strip('"')
    raise PilotError("VMState not found in showvminfo output")


def wait_for_state(cfg, wanted, timeout):
    """Wait until the VM state is one of `wanted`. Returns the state reached."""
    end = time.monotonic() + timeout
    state = vm_state(cfg)
    while state not in wanted:
        if time.monotonic() > end:
            raise PilotError("VM state is '%s', expected one of %s" % (state, sorted(wanted)))
        time.sleep(2)
        state = vm_state(cfg)
    return state


def wait_vm_window_gone(cfg, timeout=60):
    """After a power-off, the old VM window process (VirtualBoxVM.exe) can still be
    closing. Starting or restoring while it exists is what crashed the VM before.
    Wait until it is gone (or give up after `timeout` and go on)."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq VirtualBoxVM.exe", "/NH"],
                                 capture_output=True, text=True, timeout=30).stdout
        except (OSError, subprocess.TimeoutExpired):
            return
        if "VirtualBoxVM.exe" not in out:
            return
        time.sleep(2)
    if cfg.get("kill_stale_vm_process", True):
        log("VirtualBoxVM.exe still present after %d s: ending the leftover process" % timeout)
        try:
            subprocess.run(["taskkill", "/F", "/IM", "VirtualBoxVM.exe"],
                           capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            pass
        time.sleep(5)
    else:
        log("VirtualBoxVM.exe still present after %d s, going on" % timeout)


def settle(cfg):
    """Short pause so VirtualBox finishes releasing the VM between two steps."""
    time.sleep(cfg.get("settle_seconds", 10))


# ------------------------------------------------------------ step 1: clean state
def power_off_if_needed(cfg):
    """A snapshot cannot be restored while the VM runs, so switch it off first."""
    state = vm_state(cfg)
    log("VM state: " + state)
    if state in ("running", "paused", "stuck"):
        log("powering the VM off")
        result = vbm(cfg, "controlvm", cfg["vm_name"], "poweroff", timeout=120)
        if result.returncode != 0:
            raise PilotError("poweroff failed: " + short(result.stderr))
    wait_for_state(cfg, {"poweroff", "saved", "aborted", "aborted-saved"}, 90)
    wait_vm_window_gone(cfg)
    settle(cfg)


def restore_snapshot(cfg):
    """Go back to the clean snapshot. Retries: right after a poweroff VirtualBox can
    still hold the VM ('already locked by a session')."""
    last = ""
    for attempt in range(1, 6):
        result = vbm(cfg, "snapshot", cfg["vm_name"], "restore", cfg["snapshot"], timeout=300)
        if result.returncode == 0:
            log("snapshot '%s' restored" % cfg["snapshot"])
            settle(cfg)
            return
        last = short(result.stderr)
        log("restore attempt %d failed, retrying: %s" % (attempt, last))
        time.sleep(10)
    raise PilotError("snapshot restore failed: " + last)


# ------------------------------------------------------------ step 2: start and wait
def start_vm(cfg):
    """Start the VM. If the restored snapshot would resume a crashing saved memory,
    set discard_state_before_start to true in config.json (cold boot instead)."""
    if cfg.get("discard_state_before_start"):
        vbm(cfg, "discardstate", cfg["vm_name"])
        log("saved state discarded (cold boot)")
        settle(cfg)
    last = ""
    for attempt in range(1, 6):
        result = vbm(cfg, "startvm", cfg["vm_name"], "--type", cfg.get("start_type", "gui"), timeout=180)
        if result.returncode == 0:
            log("VM started")
            return
        last = short(result.stderr)
        log("start attempt %d failed, retrying: %s" % (attempt, last))
        wait_vm_window_gone(cfg)
        settle(cfg)
    raise PilotError("startvm failed: " + last)


def guest_run(cfg, exe, argv, timeout):
    """Run a program INSIDE the VM through Guest Additions and wait for its output.
    Everything after '--' is the command that runs in the guest."""
    return vbm(cfg, "guestcontrol", cfg["vm_name"], "run",
               "--username", cfg["guest_user"], "--password", cfg["guest_password"],
               "--exe", exe, "--wait-stdout", "--wait-stderr", "--", *argv,
               timeout=timeout)


def wait_guest_ready(cfg):
    """Retry a tiny command until the guest answers (right after start it is not ready)."""
    end = time.monotonic() + cfg["ready_timeout_seconds"]
    attempt = 0
    while time.monotonic() < end:
        attempt += 1
        try:
            result = guest_run(cfg, r"C:\Windows\System32\cmd.exe",
                               ["cmd.exe", "/c", "echo ready"], timeout=60)
            if result.returncode == 0 and "ready" in result.stdout:
                log("guest answers (attempt %d)" % attempt)
                return
        except PilotError:
            pass
        time.sleep(5)
    raise PilotError("the guest never answered in %d s (crash? login needed?)"
                     % cfg["ready_timeout_seconds"])


# ------------------------------------------------------------ steps 3 and 5: copy
def copy_to_guest(cfg, local_path, guest_path, attempts=4):
    """Copy a file from this PC into the VM. guest_path must be the full file name.
    Retried: right after the boot the guest session can be 'not ready' for a moment."""
    last = ""
    for attempt in range(1, attempts + 1):
        result = vbm(cfg, "guestcontrol", cfg["vm_name"], "copyto",
                     "--username", cfg["guest_user"], "--password", cfg["guest_password"],
                     os.path.abspath(local_path), guest_path, timeout=180)
        if result.returncode == 0:
            return
        last = short(result.stderr)
        log("copy attempt %d failed (%s), retrying: %s" % (attempt, guest_path, last))
        time.sleep(10)
    raise PilotError("copy to guest failed (%s): %s" % (guest_path, last))


def copy_from_guest(cfg, guest_path, local_path):
    """Copy a file from the VM to this PC. Returns True if it worked."""
    for attempt in (1, 2):
        result = vbm(cfg, "guestcontrol", cfg["vm_name"], "copyfrom",
                     "--username", cfg["guest_user"], "--password", cfg["guest_password"],
                     guest_path, local_path, timeout=600)
        if result.returncode == 0:
            return True
        time.sleep(5)
    log("could not fetch %s: %s" % (guest_path, short(result.stderr)))
    return False


# ------------------------------------------------------------ step 4: the collector
def run_collector(cfg, sample_name, limit, sample_args=(), seed=0, background_name=None, truth_dir=None, runs=1):
    """Start collector.py in the VM and wait for it to finish. Prints what it says."""
    guest_sample = cfg["guest_sample_dir"] + "\\" + sample_name
    command = "%s %s %s --limit %d --test-dir %s --out %s" % (
        cfg.get("guest_python", "python"), cfg["guest_collector_path"], guest_sample, limit,
        cfg["guest_test_dir"], cfg["guest_out_dir"])
    if seed:
        command += " --seed %d" % seed
    if runs > 1:
        command += " --runs %d" % runs
    if background_name:
        command += " --background %s\\%s" % (cfg["guest_sample_dir"], background_name)
    if truth_dir:
        command += " --truth-dir " + truth_dir
    if sample_args:
        command += " --args " + " ".join(sample_args)    # --args must stay last
    timeout = limit * max(1, runs) + cfg["collector_extra_timeout_seconds"]
    result = guest_run(cfg, r"C:\Windows\System32\cmd.exe", ["cmd.exe", "/c", command], timeout)
    for line in result.stdout.splitlines():
        if line.strip():
            log("  guest> " + line.strip())
    if result.stderr.strip():
        log("  guest stderr> " + short(result.stderr, 600))
    return result


def collect_diagnostics(cfg, run_dir):
    """After a collector failure, while the VM is still on: read how far the collector got
    (progress.log) and which programs are running. Saved in diagnostics.txt."""
    out = cfg["guest_out_dir"]
    try:
        result = guest_run(cfg, r"C:\Windows\System32\cmd.exe",
                           ["cmd.exe", "/c", "type %s\\progress.log & echo ---TASKS--- & tasklist" % out],
                           timeout=90)
    except PilotError as e:
        log("diagnostics impossible (%s): the guest does not answer" % e)
        return
    with open(os.path.join(run_dir, "diagnostics.txt"), "w", encoding="utf-8") as f:
        f.write(result.stdout)
    progress = result.stdout.split("---TASKS---")[0].strip().splitlines()
    log("collector progress before the failure (last lines of progress.log):")
    for line in progress[-6:]:
        log("  | " + line)
    log("full process list saved in diagnostics.txt")


def fetch_results(cfg, run_dir, truth=False):
    """Bring trace.csv and meta.json back. Returns the meta dictionary, or None."""
    out = cfg["guest_out_dir"]
    copy_from_guest(cfg, out + "\\meta.json", os.path.join(run_dir, "meta.json"))
    copy_from_guest(cfg, out + "\\progress.log", os.path.join(run_dir, "progress.log"))
    if truth:
        copy_from_guest(cfg, out + "\\truth.jsonl", os.path.join(run_dir, "truth.jsonl"))
    copy_from_guest(cfg, out + "\\trace.csv", os.path.join(run_dir, "trace.csv"))
    meta_path = os.path.join(run_dir, "meta.json")
    if not os.path.isfile(meta_path):
        return None
    with open(meta_path, encoding="utf-8") as f:
        return json.load(f)


# ------------------------------------------------------------ main
def run_analysis(cfg, run_dir):
    """Run the analyzer on the evidence just fetched. Never lets an error stop the pilot."""
    try:
        sys.path.insert(0, cfg["analyzer_dir"])
        import analyze
        import detect
        import report
        with open(os.path.join(run_dir, "meta.json"), encoding="utf-8") as f:
            meta = json.load(f)
        result = analyze.analyze(meta, os.path.join(run_dir, "trace.csv"), detect.Thresholds(),
                                 os.path.basename(run_dir))
        report.write_json(result, os.path.join(run_dir, "report.json"))
        report.write_markdown(result, os.path.join(run_dir, "report.md"))
        log("analysis: %s (confidence %s)" % (result["verdict"], result["confidence"]))
        for reason in result["reasons"]:
            log("  - " + reason)
        log("report: " + os.path.join(run_dir, "report.md"))
    except Exception as e:      # evidence is already saved; the analyzer can be rerun by hand
        log("analysis failed (%s): run analyze.py on the folder by hand" % e)


def parse_args():
    parser = argparse.ArgumentParser(description="Analyze one sample in the VM.")
    parser.add_argument("sample", help="path of the .exe on this PC")
    parser.add_argument("--config", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json"))
    parser.add_argument("--limit", type=int, default=None, help="time limit in seconds")
    parser.add_argument("--seed", type=int, default=0, help="fake files created in the VM before the run")
    parser.add_argument("--background", default="", help="a second exe, started next to the sample (outside its tree)")
    parser.add_argument("--truth-dir", default="", help="folder in the VM where test samples write their ground truth")
    parser.add_argument("--runs", type=int, default=1, help="launch the sample this many times (for delayed actions)")
    parser.add_argument("--no-poweroff", action="store_true", help="leave the VM on at the end")
    parser.add_argument("--no-analyze", action="store_true", help="do not run the analyzer at the end")
    parser.add_argument("--sample-args", nargs=argparse.REMAINDER, default=[],
                        help="arguments for the sample: must be the LAST option")
    return parser.parse_args()


def main():
    args = parse_args()
    cfg = load_config(args.config)
    limit = args.limit if args.limit is not None else cfg["default_limit_seconds"]

    args.sample = os.path.abspath(args.sample)           # a relative path must work too
    if args.background:
        args.background = os.path.abspath(args.background)
    if not os.path.isfile(args.sample):
        print("sample not found: " + args.sample)
        return 2
    if not os.path.isfile(cfg["collector_local_path"]):
        print("collector.py not found: " + cfg["collector_local_path"])
        return 2

    sample_name = os.path.basename(args.sample)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = os.path.join(cfg["results_dir"], "%s_%s" % (os.path.splitext(sample_name)[0], stamp))
    os.makedirs(run_dir, exist_ok=True)
    log.path = os.path.join(run_dir, "pilot.log")
    log("run folder: " + run_dir)

    started = time.monotonic()
    meta = None
    background_name = None
    failed = False
    try:
        log("1/6 clean state")
        power_off_if_needed(cfg)
        restore_snapshot(cfg)

        log("2/6 start the VM and wait for the guest")
        start_vm(cfg)
        wait_guest_ready(cfg)
        calm = cfg.get("post_boot_wait_seconds", 120)
        log("waiting %d s for the VM to calm down after boot" % calm)
        time.sleep(calm)

        log("3/6 send collector.py and the sample")
        copy_to_guest(cfg, cfg["collector_local_path"], cfg["guest_collector_path"])
        copy_to_guest(cfg, args.sample, cfg["guest_sample_dir"] + "\\" + sample_name)
        background_name = os.path.basename(args.background) if args.background else None
        if args.background:
            copy_to_guest(cfg, args.background, cfg["guest_sample_dir"] + "\\" + background_name)

        log("4/6 run the collector in the VM (limit %d s)" % limit)
        try:
            run_collector(cfg, sample_name, limit, args.sample_args, args.seed, background_name, args.truth_dir, args.runs)
        except PilotError as e:
            log("collector problem: %s" % e)
            collect_diagnostics(cfg, run_dir)

        log("5/6 fetch the evidence")
        meta = fetch_results(cfg, run_dir, truth=bool(args.truth_dir))
    except PilotError as e:
        failed = True
        log("ERROR: %s" % e)
    finally:
        # Always switch the VM off, even after an error (unless asked not to).
        if not args.no_poweroff:
            log("6/6 power off")
            try:
                vbm(cfg, "controlvm", cfg["vm_name"], "poweroff", timeout=120)
            except PilotError as e:
                log("poweroff problem: %s" % e)

    if meta and not args.no_analyze:
        run_analysis(cfg, run_dir)

    elapsed = time.monotonic() - started
    if meta:
        log("summary: root_pid=%s timed_out=%s csv_ok=%s collector_notes=%s" % (
            meta.get("root_pid"), meta.get("timed_out"), meta.get("csv_ok"), meta.get("notes")))
    else:
        failed = True
        log("no meta.json: the evidence is incomplete")
    log("finished in %.0f s -> %s" % (elapsed, run_dir))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
