"""
report.py - writes report.json (for programs) and report.md (for people).
"""
import json

LIMITS = [
    "The whole disk is examined for the sample's tree, except a list of known system noise "
    "(Windows maintenance, Defender, PyInstaller's unpacking folder...): an action inside an excluded place is invisible.",
    "The verdict rests on file actions, process creation and a short list of persistence / security-tampering "
    "places (Run keys, services, scheduled tasks, Defender and UAC settings, Startup folder). Other registry writes, "
    "network activity and checks for a virtual machine are listed in the report but do not change the verdict.",
    "Persistence methods outside that list (WMI subscriptions, COM hijacking, DLL search-order tricks) are not recognised, "
    "and a FAILED attempt to write a persistence key is not counted.",
    "A process started by Windows (a scheduled task, a service) is attributed only if it runs the sample's program "
    "or a file the sample created; any other link is not visible.",
    "A file is 'existing' when the tree touches it without having created it itself in the trace.",
    "The copy rule (existing files read, as many new files created) can also match harmless programs "
    "that convert or back up files.",
    "A sample that detects the virtual machine, waits for a date, or acts only on a later launch can show nothing; "
    "running it several times (--runs) helps only for the last case.",
    "A sample that waits for a mouse click or a window, or that is slower than the time limit, "
    "ends 'inconclusive' when nothing was seen.",
    "A process that started before the trace began has no start event, so its place in the tree is unknown.",
    "A process is identified by its PID and its start order, because Windows reuses PIDs.",
    "The thresholds are conventions chosen for this project, not universal rules.",
    "'No suspicious activity observed' is not a statement that the file is safe.",
]


def build_report(meta, root, rows, signals, verdict, confidence, reasons, evidence,
                 activity, thresholds, run_name):
    return {
        "run": run_name,
        "sample": meta.get("sample"),
        "collection": {
            "root_pid": meta.get("root_pid"),
            "timed_out": meta.get("timed_out"),
            "csv_ok": meta.get("csv_ok"),
            "limit_seconds": meta.get("limit_seconds"),
            "collector_notes": meta.get("notes", []),
        },
        "verdict": verdict,
        "confidence": confidence,
        "reasons": reasons,
        "evidence_event_ids": evidence,
        "process_tree": [
            {"depth": depth, "pid": p.pid, "name": p.name, "parent_pid": p.parent_key[0] if p.parent_key else None,
             "start_event": p.start_id, "exit_event": p.exit_id, "command_line": p.command_line,
             "related_via": p.related_via}
            for depth, p in rows] if root else [],
        "signals": {k: v for k, v in signals.items()
                    if k not in ("not_attributable", "ext_change_ids", "existing_ids", "folders", "lists", "copy_ids",
                                 "moved_ids", "self_delete_ids", "persistence_ids")},
        "other_activity": signals["lists"],
        "folders_touched": signals["folders"],
        "thresholds": vars(thresholds),
        "activity": activity,
        "not_attributable": signals["not_attributable"],
        "limits": LIMITS,
    }


def write_json(report, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)


def write_markdown(report, path):
    c = report["collection"]
    lines = ["# Analysis report: %s" % report["run"], "",
             "Sample: `%s`" % report["sample"], "",
             "## Verdict: %s (confidence: %s)" % (report["verdict"], report["confidence"]), ""]
    lines += ["- " + r for r in report["reasons"]]
    if report["evidence_event_ids"]:
        ids = report["evidence_event_ids"]
        shown = ", ".join(ids[:10]) + (" ... (%d events in total)" % len(ids) if len(ids) > 10 else "")
        lines += ["", "Evidence (row numbers in trace.csv): " + shown]

    lines += ["", "## Observation", "",
              "- Root PID (from meta.json): %s" % c["root_pid"],
              "- Time limit: %s s, reached: %s" % (c["limit_seconds"], c["timed_out"]),
              "- Trace exported: %s" % c["csv_ok"]]
    if c["timed_out"]:
        lines.append("- The observed period ended BEFORE the end of the program: later behaviour is unknown.")
    for note in c["collector_notes"]:
        lines.append("- Collector note: " + note)

    lines += ["", "## Process tree (from the Parent PID links)", ""]
    if report["process_tree"]:
        for p in report["process_tree"]:
            extra = "  [RELATED, not a child: %s]" % p["related_via"] if p["related_via"] else ""
            lines.append("%s- PID %s `%s` (parent %s, started %s)%s" % (
                "  " * p["depth"], p["pid"], p["name"], p["parent_pid"], p["start_event"], extra))
    else:
        lines.append("No tree: the root's start was not found in the trace.")

    lines += ["", "## File activity (per process)", "",
              "| Process | PID | In tree | Action | Count | First event | Last event |",
              "|---|---|---|---|---|---|---|"]
    for a in report["activity"]:
        lines.append("| %s | %s | %s | %s | %d | %s (%s) | %s (%s) |" % (
            a["process"], a["pid"], "yes" if a["in_tree"] else "NO", a["operation"], a["count"],
            a["first_event"], a["first_time"], a["last_event"], a["last_time"]))
    if not report["activity"]:
        lines.append("| (none) | | | | | | |")

    lines += ["", "## Folders touched by the sample's tree", ""]
    if report["folders_touched"]:
        lines += ["| Folder | created | written | overwritten | renamed | deleted |", "|---|---|---|---|---|---|"]
        for f in report["folders_touched"][:20]:
            lines.append("| %s | %d | %d | %d | %d | %d |" % (
                f["folder"], f.get("create", 0), f.get("write", 0), f.get("overwrite", 0),
                f.get("rename", 0), f.get("delete", 0)))
    else:
        lines.append("None.")

    lines += ["", "## Not attributable to the sample", ""]
    if report["not_attributable"]:
        lines.append("Seen in the VM but done by processes OUTSIDE the sample's tree. "
                     "They do not count against the sample.")
        lines.append("")
        for n in report["not_attributable"]:
            lines.append("- PID %s `%s`: %d renames, %d deletions, %d writes (e.g. %s)" % (
                n["pid"], n["process"], n["renames"], n["deletes"], n["writes"], ", ".join(n["event_ids"][:3])))
    else:
        lines.append("None.")

    s = report["signals"]
    lines += ["", "## Signals (inside the tree)", "",
              "- Renames with an extension change: %d (threshold %d)" % (s["renames_ext_changed"], report["thresholds"]["rename_ext_changes"]),
              "- Existing files rewritten, overwritten or deleted: %d (threshold %d)" % (s["existing_touched"], report["thresholds"]["existing_files"]),
              "- Existing files read: %d, new files created: %d (copy rule thresholds %d / %d)" % (s["existing_read"], s["created_files"], report["thresholds"]["copied_files"], report["thresholds"]["copied_files"]),
              "- Existing files moved to another folder: %d (threshold %d)" % (s["moved_existing"], report["thresholds"]["moved_files"]),
              "- Deletions of the sample's own program file: %d" % s["self_deleted"],
              "- Persistence or security-tampering actions (counted in the verdict): %d" % s["persistence_actions"],
              "- Largest burst: %d files within %g s (threshold %d)" % (s["burst_max_files"], report["thresholds"]["burst_seconds"], report["thresholds"]["burst_files"]),
              "- Files created: %d" % s["created_files"],
              "- Renames whose new name could not be read: %d" % s["renames_target_unknown"]]

    o = report["other_activity"]
    lines += ["", "## Existing files touched by the sample's tree (listed even below the thresholds)", ""]
    lines += ["- " + x for x in o["existing_files_touched"]] or ["None."]
    if o["renames"]:
        lines += ["", "## Renames by the sample's tree", ""] + ["- " + x for x in o["renames"]]
    lines += ["", "## Other activity observed (listed, NOT part of the verdict)", "",
              "- Registry writes/deletes (ordinary ones; persistence keys are judged separately): %d" % s["registry_writes"]]
    lines += ["  - " + x for x in o["registry"]]
    lines.append("- Network events: %d" % s["network_events"])
    lines += ["  - " + x for x in o["network"]]
    lines.append("- Looked for virtual-machine markers: %d" % s["vm_probes"])
    lines += ["  - " + x for x in o["vm_probes"]]
    if s["vm_probes"]:
        lines.append("  - WARNING: a program that checks for a virtual machine may behave differently here than on a real PC.")

    lines += ["", "## Limits", ""] + ["- " + l for l in report["limits"]]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
