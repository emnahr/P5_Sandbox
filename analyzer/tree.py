"""
tree.py - builds the process tree and says which events belong to the sample.

Key idea: a process is NOT identified by its PID alone. Windows reuses PIDs, so
a process is (PID, start number): the 1st start of PID 2464, the 2nd start...
Membership comes from the Parent PID chain, never from the process name.
"""
import ntpath
from dataclasses import dataclass, field

import parse


@dataclass
class Proc:
    key: tuple                  # (pid, start number); start number 0 = already running before the trace
    pid: int
    name: str = "?"
    parent_key: tuple = None
    start_id: str = None        # event id of its Process Start (None if started before the trace)
    start_seconds: float = None
    command_line: str = ""
    exit_id: str = None
    children: list = field(default_factory=list)
    in_tree: bool = False
    related_via: str = ""      # why a process outside the parent/child chain is counted (e.g. a scheduled task)


def build_processes(events):
    """Walk the events in order. Returns (procs, owners):
    procs  = {key: Proc}
    owners = for each event, the key of the process that did it."""
    procs = {}
    current = {}        # pid -> key of the process currently using that PID
    starts = {}         # pid -> how many starts we have seen
    owners = []

    def get(key, name="?"):
        if key not in procs:
            procs[key] = Proc(key=key, pid=key[0], name=name)
        return procs[key]

    for ev in events:
        if ev.operation == "Process Start":
            starts[ev.pid] = starts.get(ev.pid, 0) + 1
            key = (ev.pid, starts[ev.pid])
            proc = get(key, ev.process_name)
            proc.name = ev.process_name
            proc.start_id = ev.id
            proc.start_seconds = ev.seconds
            proc.command_line = parse.command_line(ev.detail)
            ppid = parse.parent_pid(ev.detail)
            if ppid is not None:
                parent_key = current.get(ppid, (ppid, 0))   # (ppid, 0): started before the trace
                get(parent_key)
                proc.parent_key = parent_key
                procs[parent_key].children.append(key)
            current[ev.pid] = key
            owners.append(key)
            continue
        key = current.get(ev.pid, (ev.pid, 0))
        proc = get(key, ev.process_name)
        if proc.name == "?":
            proc.name = ev.process_name
        if ev.operation == "Process Exit":
            proc.exit_id = ev.id
        owners.append(key)
    return procs, owners


def find_root(procs, root_pid, sample_path=None):
    """The root is the process the collector launched: meta.json gives its PID.
    If that PID started more than once in the trace, take the one whose command
    line names the sample. Returns the Proc, or None if its start is not in the trace."""
    candidates = [p for p in procs.values() if p.pid == root_pid and p.start_id]
    candidates.sort(key=lambda p: p.key[1])
    if not candidates:
        return None
    if sample_path:
        full = ntpath.normcase(sample_path)
        base = ntpath.basename(full)
        for wanted in (full, base):
            for p in candidates:
                if wanted and wanted in ntpath.normcase(p.command_line):
                    return p
    return candidates[0]


def mark_family(procs, root):
    """Mark the root and all its descendants (children, grandchildren...) as in_tree."""
    stack = [root.key]
    while stack:
        proc = procs[stack.pop()]
        if proc.in_tree:
            continue
        proc.in_tree = True
        stack.extend(proc.children)


def image_of(command_line):
    """The program path at the start of a command line: '"C:\\a b\\x.exe" --flag' -> C:\\a b\\x.exe"""
    text = (command_line or "").strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[1:end] if end > 0 else text[1:]
    return text.split(" ")[0] if text else ""


def add_related(procs, image_paths, argument_paths):
    """Processes that are NOT children of the sample but run what belongs to it:
      - their program is the sample's own image (the sample started again, e.g. by a scheduled task, or a
        second launch), or a program/script the sample created;
      - or they take a file the sample created as argument (powershell -File created.ps1).
    The collector's own command line mentions the sample path as an ARGUMENT, so for the sample itself only
    the program (image) counts. Returns the processes added."""
    added = []
    for proc in list(procs.values()):
        if proc.in_tree or not proc.start_id:
            continue
        image = ntpath.normcase(image_of(proc.command_line))
        command = ntpath.normcase(proc.command_line)
        via = ""
        if image in image_paths:
            via = "runs %s (the sample or a program it created) but is not its child" % image
        else:
            for path in argument_paths:
                if path in command:
                    via = "runs a file the sample created: %s" % path
                    break
        if via:
            proc.related_via = via
            mark_family(procs, proc)
            added.append(proc)
    return added


def tree_rows(procs, root):
    """The tree as a flat list [(depth, Proc)], parents before children."""
    rows = []

    def walk(key, depth):
        proc = procs[key]
        rows.append((depth, proc))
        for child in sorted(proc.children, key=lambda k: procs[k].start_seconds or 0):
            walk(child, depth + 1)

    walk(root.key, 0)
    for proc in sorted((p for p in procs.values() if p.related_via), key=lambda p: p.start_seconds or 0):
        walk(proc.key, 1)           # related processes hang under the root, marked in the report
    return rows
