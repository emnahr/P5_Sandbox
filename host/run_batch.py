"""
run_batch.py - runs on the HOST PC. Runs the pilot on every sample listed in
samples/expected.csv, one after the other, and compares the verdict OBTAINED with
the verdict EXPECTED (written before the run). Saves results/batch_summary.md.

A run takes about 7 minutes (the VM restarts from the clean snapshot each time).

Usage:  python run_batch.py                      (all samples of the default set)
        python run_batch.py --set samples_external   (another set: its own expected.csv and dist\\)
        python run_batch.py locker30 waits_input (only these)
"""
import csv
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
PILOT = os.path.join(HERE, "pilot.py")
SET = "samples"                  # folder of the sample set (expected.csv and dist\\); see --set
RESULTS = os.path.join(ROOT, "results")


def paths():
    return (os.path.join(ROOT, SET, "expected.csv"), os.path.join(ROOT, SET, "dist"))


def run_one(row):
    """Run the pilot for one sample. Returns (obtained verdict, run folder, note)."""
    exe = os.path.join(paths()[1], row["sample"] + ".exe")
    if not os.path.isfile(exe):
        return "NOT BUILT", "", "run build_samples.py first"
    command = [sys.executable, PILOT, exe, "--limit", row["limit"]]
    if int(row["seed"] or 0) > 0:
        command += ["--seed", row["seed"]]
    if row.get("background"):
        command += ["--background", os.path.join(paths()[1], row["background"] + ".exe")]
    if row.get("truth_dir"):
        command += ["--truth-dir", row["truth_dir"]]
    if row["args"]:
        command += ["--sample-args"] + row["args"].split()
    result = subprocess.run(command, capture_output=True, text=True)
    match = re.search(r"run folder: (.+)", result.stdout)
    run_dir = match.group(1).strip() if match else ""
    report = os.path.join(run_dir, "report.json")
    if not run_dir or not os.path.isfile(report):
        return "NO REPORT", run_dir, "see pilot.log in the run folder"
    with open(report, encoding="utf-8") as f:
        verdict = json.load(f)["verdict"]
    note = ""
    if os.path.isfile(os.path.join(run_dir, "truth.jsonl")):
        sys.path.insert(0, os.path.join(ROOT, "analyzer"))
        import compare_truth
        check = compare_truth.compare(run_dir, row.get("background") or None)
        note = "truth: " + ("consistent" if check["ok"] else "MISMATCH " + "; ".join(check["problems"]))
    return verdict, run_dir, note


def run_with_retry(row, retries=1):
    """An infrastructure failure (VM crash, no report) is not a verdict: try again once."""
    for attempt in range(retries + 1):
        obtained, run_dir, note = run_one(row)
        if obtained not in ("NO REPORT",):
            return obtained, run_dir, note + (" (after %d retry)" % attempt if attempt else "")
        print("  no report, retrying ...", flush=True)
        time.sleep(30)
    return obtained, run_dir, note


def main():
    global SET
    argv = sys.argv[1:]
    if "--set" in argv:
        SET = argv[argv.index("--set") + 1]
        del argv[argv.index("--set"):argv.index("--set") + 2]
    wanted = set(argv)
    with open(paths()[0], newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if not wanted or r["sample"] in wanted]
    lines = ["# Batch results, %s" % datetime.now().strftime("%Y-%m-%d %H:%M"), "",
             "| Sample | Expected | Obtained | Match | Truth check | Run folder |", "|---|---|---|---|---|---|"]
    matches = 0
    for row in rows:
        print("running %s ..." % row["sample"], flush=True)
        obtained, run_dir, note = run_with_retry(row)
        time.sleep(20)
        ok = obtained == row["expected"]
        matches += ok
        print("  expected: %-32s obtained: %-32s %s %s" % (row["expected"], obtained, "OK" if ok else "DIFFERENT", note), flush=True)
        lines.append("| %s | %s | %s | %s | %s | %s |" % (
            row["sample"], row["expected"], obtained, "yes" if ok else "**NO**",
            note.replace("truth: ", "") if note.startswith("truth:") else "-", os.path.basename(run_dir)))
    lines += ["", "%d of %d as expected." % (matches, len(rows))]
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "batch_summary_%s.md" % SET if SET != "samples" else "batch_summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n%d of %d as expected. Saved: results\\batch_summary.md" % (matches, len(rows)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
