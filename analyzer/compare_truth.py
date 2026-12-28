"""
compare_truth.py - checks the analyzer's report against the GROUND TRUTH that an
independent test sample wrote about itself (what each process really did, with its PID).

For one run folder (report.json + truth.jsonl) it verifies:
  1. every process the sample says it ran is in the process tree of the report;
  2. processes of a background program (if any) are NOT in the tree;
  3. for every process, the number of renames seen in the trace equals the number it did.

Usage:  python compare_truth.py RUN_FOLDER [background scenario name]
"""
import json
import os
import re
import sys
from collections import Counter


def load_truth(path):
    items = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                items.append(json.loads(line))
            except ValueError:
                continue
    return items


def expected_facts(truth, background=None):
    """From the truth lines: who belongs to the sample, who is an outsider, who renamed how much."""
    family, outsiders, renames = set(), set(), Counter()
    for item in truth:
        outside = bool(background) and item.get("scenario") == background
        side = outsiders if outside else family
        if item.get("pid"):
            side.add(item["pid"])
        if item.get("action") == "rename":
            renames[item["pid"]] += 1
        if item.get("action") == "spawn":
            target = item.get("target", "")
            m = re.search(r"pid=(\d+)", target)
            if m:
                child = int(m.group(1))
                side.add(child)
                n = re.search(r"\((\d+) renommages\)", target)    # e.g. a cmd.exe that renames 10 files
                if n:
                    renames[child] += int(n.group(1))
    return family, outsiders, renames


def compare(run_dir, background=None):
    truth = load_truth(os.path.join(run_dir, "truth.jsonl"))
    with open(os.path.join(run_dir, "report.json"), encoding="utf-8") as f:
        report = json.load(f)
    in_tree = {p["pid"] for p in report["process_tree"]}
    seen_renames = Counter()
    for row in report["activity"]:
        if row["operation"] == "rename":
            seen_renames[row["pid"]] += row["count"]

    family, outsiders, renames = expected_facts(truth, background)
    rows, problems = [], []
    for pid in sorted(family):
        ok = pid in in_tree
        rows.append((pid, "sample's family", "in tree", ok))
        if not ok:
            problems.append("PID %d belongs to the sample but is not in the tree" % pid)
    for pid in sorted(outsiders):
        ok = pid not in in_tree
        rows.append((pid, "outside program", "not in tree", ok))
        if not ok:
            problems.append("PID %d is an outsider but was put in the tree" % pid)
    for pid, expected in sorted(renames.items()):
        ok = seen_renames[pid] == expected
        rows.append((pid, "renames", "truth %d / trace %d" % (expected, seen_renames[pid]), ok))
        if not ok:
            problems.append("PID %d: %d renames in the truth, %d in the trace" % (pid, expected, seen_renames[pid]))
    return {"ok": not problems, "rows": rows, "problems": problems}


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    result = compare(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    for pid, what, detail, ok in result["rows"]:
        print("%-6d %-18s %-22s %s" % (pid, what, detail, "OK" if ok else "MISMATCH"))
    print("truth check:", "all consistent" if result["ok"] else "; ".join(result["problems"]))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
