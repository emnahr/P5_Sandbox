"""
analyze.py - runs on the HOST PC. Reads one run folder made by pilot.py
(trace.csv + meta.json) and writes report.json and report.md next to them.

Usage:
    python analyze.py C:\\...\\results\\rename30_20261223_084352
    python analyze.py RUN_FOLDER --rename-threshold 10 --existing-threshold 10

Steps: read the events -> build the process tree from the Parent PID links
-> label each event 'in the tree' or 'not attributable' -> look for signals
-> verdict -> report. Standard library only.
"""
import argparse
import json
import ntpath
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import detect      # noqa: E402
import parse       # noqa: E402
import report      # noqa: E402
import tree        # noqa: E402


def analyze(meta, csv_path, thresholds, run_name="run", extra_exclude=()):
    """The whole analysis. Returns the report dictionary."""
    exclude = list(extra_exclude)
    if meta.get("out_dir"):
        exclude.append(meta["out_dir"].rstrip("\\") + "\\")   # the collector's own output folder
    if meta.get("truth_dir"):
        exclude.append(meta["truth_dir"].rstrip("\\") + "\\")      # ground-truth files written by test samples
    events = list(parse.read_events(csv_path, extra_exclude=exclude))
    procs, owners = tree.build_processes(events)

    root = tree.find_root(procs, meta.get("root_pid"), meta.get("sample"))
    rows = []
    if root:
        tree.mark_family(procs, root)
        rows = tree.tree_rows(procs, root)

    if root:
        # Processes that run the sample's program or something it created, without being its
        # children (a scheduled task, a second launch): attribute them too. Repeat until stable.
        sample = ntpath.normcase(meta.get("sample") or "")
        for _ in range(3):
            created = detect.created_by_tree(events, owners, procs)
            executables = {p for p in created if ntpath.splitext(p)[1] in detect.EXEC_EXTENSIONS}
            added = tree.add_related(procs, {sample} | executables if sample else executables, executables)
            if not added:
                break
        rows = tree.tree_rows(procs, root)

    signals = detect.collect(events, owners, procs, thresholds, meta.get("sample"))
    verdict, confidence, reasons, evidence = detect.decide(signals, meta, root is not None, thresholds)
    activity = detect.activity(events, owners, procs)
    return report.build_report(meta, root, rows, signals, verdict, confidence, reasons,
                               evidence, activity, thresholds, run_name)


def main():
    parser = argparse.ArgumentParser(description="Analyze one run folder.")
    parser.add_argument("run_dir", help="folder with trace.csv and meta.json")
    parser.add_argument("--rename-threshold", type=int, default=10)
    parser.add_argument("--existing-threshold", type=int, default=10)
    parser.add_argument("--burst-threshold", type=int, default=10)
    parser.add_argument("--burst-seconds", type=float, default=5.0)
    parser.add_argument("--exclude", action="append", default=[],
                        help="extra path fragment to ignore (can be repeated)")
    args = parser.parse_args()

    csv_path = os.path.join(args.run_dir, "trace.csv")
    meta_path = os.path.join(args.run_dir, "meta.json")
    if not os.path.isfile(csv_path) or not os.path.isfile(meta_path):
        print("trace.csv or meta.json missing in " + args.run_dir)
        return 2
    with open(meta_path, encoding="utf-8") as f:
        meta = json.load(f)

    thresholds = detect.Thresholds(args.rename_threshold, args.existing_threshold,
                                   args.burst_threshold, args.burst_seconds)
    result = analyze(meta, csv_path, thresholds, os.path.basename(os.path.normpath(args.run_dir)),
                     args.exclude)
    report.write_json(result, os.path.join(args.run_dir, "report.json"))
    report.write_markdown(result, os.path.join(args.run_dir, "report.md"))
    print("verdict: %s (confidence %s)" % (result["verdict"], result["confidence"]))
    for r in result["reasons"]:
        print("  - " + r)
    print("report written: %s" % os.path.join(args.run_dir, "report.md"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
