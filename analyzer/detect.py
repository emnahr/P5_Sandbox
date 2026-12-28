"""
detect.py - looks for suspicious behaviour and writes the verdict.

Only events from processes IN THE SAMPLE'S TREE count against the sample, anywhere on the
disk (system noise excluded, see parse.py). The same actions done by other processes are
listed as "not attributable".

A file is "existing" if the tree touches it without having created it itself (the trace
shows creations: CreateFile with OpenResult Created). A file the tree created and then
renamed keeps the "created" status under its new name.

Signals that make a sample SUSPECT (thresholds can be changed on the command line):
  S1  renames that change the extension .................. >= 10 distinct files
  S2  existing files rewritten, overwritten or deleted ..... >= 10 distinct files
  S4  copy pattern: existing files READ and as many NEW files created ... >= 10 and >= 10
  S5  existing files MOVED to another folder ............... >= 10 distinct files
  S6  the sample deletes its own program file .............. at least 1
  S7  persistence or security tampering ................... at least 1 (Run key, scheduled task, service,
      Defender or UAC settings, Startup folder, shadow-copy deletion...)
Signal that only raises the confidence:
  S3  burst: many files modified in a few seconds ......... >= 10 files in 5 s
Listed in the report, but NOT part of the verdict: ordinary registry writes, network activity,
virtual-machine checks, and files touched below the thresholds.

Verdict:
  suspect                          S1, S2, S4, S5, S6 or S7 (confidence "high" with S3 or with two signals)
  inconclusive                     no signal, but the observation is incomplete
  no suspicious activity observed  no signal, observation complete (never "safe")
"""
import ntpath
import re
from collections import Counter, defaultdict
from dataclasses import dataclass

import parse
import tree

FILE_KINDS = ("create", "overwrite", "write", "rename", "delete")
# S7 - persistence and security tampering. Ordinary registry writes are only listed; WRITES to these
# places make a sample suspect: they start a program with Windows, hijack one, or switch protection off.
PERSISTENCE_KEYS = [
    (re.compile(r"\\currentversion\\run(once|services|servicesonce)?(ex)?(\\|$)"), "starts a program with Windows (Run key)"),
    (re.compile(r"\\winlogon\\(shell|userinit|taskman|notify)"), "changes the Windows logon programs"),
    (re.compile(r"\\image file execution options\\"), "hijacks a program with a debugger (IFEO)"),
    (re.compile(r"\\currentcontrolset\\services\\"), "creates or changes a Windows service"),
    (re.compile(r"\\schedule\\taskcache\\"), "creates a scheduled task"),
    (re.compile(r"\\windows defender\\(exclusions|real-time protection)|disableantispyware|disablerealtimemonitoring"),
     "switches off or bypasses Windows Defender"),
    (re.compile(r"\\policies\\system\\(enablelua|consentpromptbehavioradmin)"), "weakens UAC"),
    (re.compile(r"\\session manager\\bootexecute|\\appinit_dlls|\\active setup\\installed components"),
     "runs code at boot or in every program"),
]
PERSISTENCE_FILE_LABEL = "drops a file where Windows runs it later (Startup folder or Tasks folder)"
# Programs started by the sample's tree that are classic tools of persistence or of ransomware.
SUSPECT_COMMANDS = [
    (re.compile(r"schtasks(\.exe)?\b.*\s/create\b", re.I), "creates a scheduled task (schtasks /create)"),
    (re.compile(r"vssadmin(\.exe)?\b.*\bdelete\b.*\bshadows?\b", re.I), "deletes the shadow copies (vssadmin)"),
    (re.compile(r"wbadmin(\.exe)?\b.*\bdelete\b", re.I), "deletes backups (wbadmin)"),
    (re.compile(r"bcdedit(\.exe)?\b.*(recoveryenabled|bootstatuspolicy)", re.I), "disables Windows recovery (bcdedit)"),
    (re.compile(r"wevtutil(\.exe)?\s+(cl|clear-log)\b", re.I), "clears the Windows event logs (wevtutil)"),
    (re.compile(r"wmic(\.exe)?\b.*\bprocess\b.*\bcall\b.*\bcreate\b", re.I),
     "launches a program through WMI (wmic process call create)"),
    (re.compile(r"(invoke-wmimethod|invoke-cimmethod)\b.*\bwin32_process\b.*\bcreate\b", re.I),
     "launches a program through WMI (PowerShell cmdlet)"),
    (re.compile(r"(taskkill|stop-process)\b.*\b(procmon(64)?|sysmon(64)?)\b", re.I),
     "tries to stop the monitoring tool (Procmon/Sysmon)"),
]
EXEC_EXTENSIONS = {".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".py", ".com", ".scr", ".lnk"}


@dataclass
class Thresholds:
    rename_ext_changes: int = 10
    existing_files: int = 10
    burst_files: int = 10
    burst_seconds: float = 5.0
    copied_files: int = 10
    moved_files: int = 10


def classify(ev):
    """What kind of action is this event? create / overwrite / write / rename / delete /
    read / registry / network, or None."""
    op = ev.operation
    if op.startswith("SetRename"):
        return "rename"
    if op.startswith("SetDisposition"):
        return "delete" if parse.is_delete(ev.detail) else None
    if op == parse.WRITE_OP:
        return "write"
    if op == parse.READ_OP:
        return "read"
    if op in parse.REG_OPS:
        return "registry"
    if parse.is_network_op(op):
        return "network"
    if op == parse.CREATE_OP:
        result = parse.open_result(ev.detail)
        if result == "Created":
            return "create"
        if result in ("Overwritten", "Superseded"):
            return "overwrite"
    return None


def max_in_window(items, seconds):
    """items = [(time, file)]. Largest number of DISTINCT files in any window of `seconds`."""
    items = sorted(items)
    best, left, counts = 0, 0, Counter()
    for t, name in items:
        counts[name] += 1
        while t - items[left][0] > seconds:
            counts[items[left][1]] -= 1
            if counts[items[left][1]] == 0:
                del counts[items[left][1]]
            left += 1
        best = max(best, len(counts))
    return best


def created_by_tree(events, owners, procs):
    """Paths (normalised) that processes of the tree created, renames included."""
    created = set()
    for ev, owner in zip(events, owners):
        if not procs[owner].in_tree or ev.result != "SUCCESS":
            continue
        kind = classify(ev)
        key = ntpath.normcase(ev.path)
        if kind == "create":
            created.add(key)
        elif kind == "rename" and key in created:
            target = parse.rename_target(ev.detail)
            if target:
                created.add(ntpath.normcase(target))
    return created


def stem(path):
    return ntpath.splitext(ntpath.basename(path))[0].split(".")[0]


def collect(events, owners, procs, thresholds=None, sample_path=None):
    """Sort the events into 'in the tree' and 'not attributable' and count things."""
    thresholds = thresholds or Thresholds()
    # the sample's own program files: the sample path and the program of each process in the tree
    self_paths = {ntpath.normcase(sample_path)} if sample_path else set()
    for proc in procs.values():
        if proc.in_tree and proc.command_line:
            self_paths.add(ntpath.normcase(tree.image_of(proc.command_line)))

    probes, registry, network = {}, {}, {}
    persistence = []                 # (event id, what it does, detail)
    for proc in procs.values():
        if proc.in_tree and proc.start_id and proc.command_line:
            for pattern, label in SUSPECT_COMMANDS:
                if pattern.search(proc.command_line):
                    persistence.append((proc.start_id, label, proc.command_line[:120]))
    created = set()             # paths the tree created (normalised)
    created_list = []
    renames = {}                # old path -> (event, extension changed True/False/None)
    renamed_list = []
    existing = {}               # path -> first event that touched an existing file
    existing_read = {}          # path -> first event that read an existing file
    moved_existing = {}         # old path -> event (moved to another folder)
    self_deleted = []
    folders = {}
    burst_items = []
    outside = defaultdict(Counter)
    outside_ids = defaultdict(list)

    for ev, owner in zip(events, owners):
        if ev.operation in parse.PROCESS_OPS:
            continue
        proc = procs[owner]
        key = ntpath.normcase(ev.path)
        kind = classify(ev)

        if proc.in_tree and parse.is_vm_marker(ev.path):          # VM check: listed, any result
            probes.setdefault(key, ev)
        if kind is None or ev.result != "SUCCESS":
            continue

        if not proc.in_tree:
            if kind in FILE_KINDS:
                outside[(proc.name, proc.pid)][kind] += 1
                outside_ids[(proc.name, proc.pid)].append(ev.id)
            continue

        if kind == "registry":
            registry.setdefault((ev.operation, ev.path), ev)
            # a WRITE, not a delete. RegCreateKey is also logged when a program merely OPENS an existing key
            # (Disposition: REG_OPENED_EXISTING_KEY): only a really new key counts.
            if ev.operation == "RegSetValue" or (ev.operation == "RegCreateKey"
                                                 and "REG_CREATED_NEW_KEY" in ev.detail):
                for pattern, label in PERSISTENCE_KEYS:
                    if pattern.search(key):
                        persistence.append((ev.id, label, ev.path))
                        break
            continue
        if kind == "network":
            network.setdefault((ev.operation, ev.path), ev)
            continue
        if kind == "read":
            if key not in created and key not in self_paths:
                existing_read.setdefault(key, ev)
            continue

        if kind in ("create", "write", "rename") and parse.is_persistence_file(ev.path):
            persistence.append((ev.id, PERSISTENCE_FILE_LABEL, ev.path))
        folder = ntpath.dirname(ev.path)
        entry = folders.setdefault(ntpath.normcase(folder), [folder, Counter()])
        entry[1][kind] += 1

        if kind == "delete" and key in self_paths:
            self_deleted.append(ev)
        if kind == "create":
            created.add(key)
            created_list.append(ev)
        elif kind == "rename":
            target = parse.rename_target(ev.detail)
            changed = None
            was_created = key in created
            if target:
                new_key = ntpath.normcase(target)
                changed = ntpath.splitext(key)[1] != ntpath.splitext(new_key)[1]
                if was_created:                          # a created file keeps its status
                    created.add(new_key)
                elif ntpath.dirname(key) != ntpath.dirname(new_key):
                    moved_existing.setdefault(key, ev)   # an EXISTING file moved to another folder
                renamed_list.append("%s -> %s" % (ev.path, target))
            renames.setdefault(key, (ev, changed))
            burst_items.append((ev.seconds, key))
        elif kind in ("write", "overwrite", "delete") and key not in created:
            existing.setdefault(key, ev)
            burst_items.append((ev.seconds, key))

    ext_changes = [ev for ev, changed in renames.values() if changed]
    read_stems = {stem(k) for k in existing_read}
    pairs = sum(1 for ev in created_list
                if any(stem(ev.path) and (stem(ev.path) == s or stem(ev.path).startswith(s)) for s in read_stems if s))
    copy_ids = [e.id for e in list(existing_read.values())[:50]] + [e.id for e in created_list[:50]]
    return {
        "created_files": len(created_list),
        "renames_in_tree": len(renames),
        "renames_ext_changed": len(ext_changes),
        "renames_target_unknown": sum(1 for _, c in renames.values() if c is None),
        "existing_touched": len(existing),
        "existing_read": len(existing_read),
        "copy_name_pairs": pairs,
        "moved_existing": len(moved_existing),
        "self_deleted": len(self_deleted),
        "burst_max_files": max_in_window(burst_items, thresholds.burst_seconds),
        "persistence_actions": len(persistence),
        "persistence_ids": [i for i, _, _ in persistence][:50],
        "registry_writes": len(registry),
        "network_events": len(network),
        "vm_probes": len(probes),
        "ext_change_ids": [e.id for e in ext_changes],
        "existing_ids": [e.id for e in existing.values()],
        "copy_ids": copy_ids,
        "moved_ids": [e.id for e in moved_existing.values()],
        "self_delete_ids": [e.id for e in self_deleted],
        "lists": {
            "existing_files_touched": [e.path for e in list(existing.values())[:50]],
            "renames": renamed_list[:50],
            "registry": ["%s %s" % k for k in list(registry)[:20]],
            "persistence": ["%s: %s" % (label, detail) for _, label, detail in persistence[:10]],
            "network": ["%s %s" % k for k in list(network)[:20]],
            "vm_probes": [e.path for e in list(probes.values())[:20]],
        },
        "folders": [dict(folder=name, **dict(c)) for _, (name, c) in
                    sorted(folders.items(), key=lambda kv: -sum(kv[1][1].values()))],
        "not_attributable": [
            {"process": name, "pid": pid, "renames": c["rename"], "deletes": c["delete"],
             "writes": c["write"] + c["overwrite"], "creates": c["create"],
             "event_ids": outside_ids[(name, pid)][:20]}
            for (name, pid), c in sorted(outside.items(), key=lambda kv: -sum(kv[1].values()))
            if c["rename"] or c["delete"] or c["write"] + c["overwrite"] >= 10][:15],
    }


def decide(signals, meta, root_found, thresholds):
    """Return (verdict, confidence, reasons, evidence ids)."""
    s1 = signals["renames_ext_changed"] >= thresholds.rename_ext_changes
    s2 = signals["existing_touched"] >= thresholds.existing_files
    s3 = signals["burst_max_files"] >= thresholds.burst_files
    s4 = (signals["existing_read"] >= thresholds.copied_files
          and signals["created_files"] >= thresholds.copied_files)
    s5 = signals["moved_existing"] >= thresholds.moved_files
    s6 = signals["self_deleted"] >= 1
    s7 = signals["persistence_actions"] >= 1
    timed_out = bool(meta.get("timed_out"))
    csv_ok = meta.get("csv_ok", True)
    reasons, evidence = [], []

    if s1:
        reasons.append("%d files were renamed with a different extension by the sample's tree (threshold %d)"
                       % (signals["renames_ext_changed"], thresholds.rename_ext_changes))
        evidence += signals["ext_change_ids"]
    if s2:
        reasons.append("%d existing files were rewritten, overwritten or deleted by the sample's tree (threshold %d)"
                       % (signals["existing_touched"], thresholds.existing_files))
        evidence += signals["existing_ids"]
    if s4:
        reasons.append("copy pattern: the tree read %d existing files and created %d new files (%d with a related name)"
                       % (signals["existing_read"], signals["created_files"], signals["copy_name_pairs"]))
        evidence += signals["copy_ids"]
    if s5:
        reasons.append("%d existing files were moved to another folder by the sample's tree (threshold %d)"
                       % (signals["moved_existing"], thresholds.moved_files))
        evidence += signals["moved_ids"]
    if s6:
        reasons.append("the sample deleted its own program file (it removes the evidence)")
        evidence += signals["self_delete_ids"]
    if s7:
        shown = "; ".join(x for x in signals["lists"]["persistence"][:3])
        reasons.append("persistence or security tampering by the sample's tree (%d action(s)): %s"
                       % (signals["persistence_actions"], shown))
        evidence += signals["persistence_ids"]
    if s1 or s2 or s4 or s5 or s6 or s7:
        count = sum([s1, s2, s4, s5, s6, s7])
        if s3:
            reasons.append("the changes came in a burst: up to %d files within %g seconds"
                           % (signals["burst_max_files"], thresholds.burst_seconds))
        if not csv_ok or timed_out:
            reasons.append("the observation is incomplete, but the events above are real evidence")
        return "suspect", ("high" if (s3 or count >= 2) else "medium"), reasons, evidence[:200]

    if not root_found:
        return "inconclusive", "low", ["the sample's start was not found in the trace: no tree could be built"], []
    if not csv_ok:
        return "inconclusive", "low", ["the trace export failed or is incomplete"], []
    if timed_out:
        return ("inconclusive", "low",
                ["the time limit stopped the observation before the program ended (it may be waiting "
                 "for input or a click, or simply slow); what it did afterwards is unknown"], [])
    reasons.append("no signal reached its threshold inside the sample's tree, and the observation was complete")
    below = []
    if signals["existing_touched"]:
        below.append("%d existing files touched (threshold %d)" % (signals["existing_touched"], thresholds.existing_files))
    if signals["renames_ext_changed"]:
        below.append("%d renames with an extension change (threshold %d)" % (signals["renames_ext_changed"], thresholds.rename_ext_changes))
    if signals["moved_existing"]:
        below.append("%d existing files moved (threshold %d)" % (signals["moved_existing"], thresholds.moved_files))
    if below:
        reasons.append("below the thresholds but present, see the lists in the report: " + "; ".join(below))
    reasons.append("this does NOT prove the file is safe: only what was observed is covered")
    return "no suspicious activity observed", "medium", reasons, []


def activity(events, owners, procs):
    """Per process and kind of file action: count and first/last event, for the timeline."""
    summary = {}
    for ev, owner in zip(events, owners):
        if ev.operation in parse.PROCESS_OPS or ev.result != "SUCCESS":
            continue
        kind = classify(ev)
        if kind not in FILE_KINDS:
            continue
        proc = procs[owner]
        row = summary.setdefault((owner, kind), {
            "process": proc.name, "pid": proc.pid, "in_tree": proc.in_tree, "operation": kind,
            "count": 0, "first_event": ev.id, "first_time": ev.time_text})
        row["count"] += 1
        row["last_event"] = ev.id
        row["last_time"] = ev.time_text
    rows = sorted(summary.values(), key=lambda r: r["first_event"])
    # Keep the report readable: everything from the tree, plus the 15 busiest outsiders.
    inside = [r for r in rows if r["in_tree"]]
    outside = sorted((r for r in rows if not r["in_tree"]), key=lambda r: -r["count"])[:15]
    return inside + outside
