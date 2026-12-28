"""
parse.py - reads Procmon's trace.csv and keeps only the events the analyzer needs.

The CSV has one row per event. Columns used:
    Time of Day, Process Name, PID, Operation, Path, Result, Detail

Event identifiers: "E0000123" means row 123 of trace.csv (first data row = 1),
so any identifier in the report can be found again in the CSV.

Events kept: process start/exit, file creation (CreateFile that really created or
overwrote a file), writes, renames, deletions. Anywhere on the disk, except
known system noise (see NOISE_*).
"""
import csv
import ntpath
import re
from dataclasses import dataclass

PROCESS_OPS = {"Process Start", "Process Exit"}
FILE_OPS_PREFIXES = ("SetRename", "SetDisposition")   # renames and deletions
WRITE_OP = "WriteFile"
CREATE_OP = "CreateFile"
CREATE_RESULTS = {"Created", "Overwritten", "Superseded"}
READ_OP = "ReadFile"
REG_OPS = {"RegSetValue", "RegCreateKey", "RegDeleteKey", "RegDeleteValue"}   # registry WRITES only
NET_PREFIXES = ("TCP ", "UDP ")

# Reads of system files and libraries are not interesting: only documents/data count for the copy rule.
READ_SKIP_PREFIXES = ["c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\"]
READ_SKIP_EXT = {".dll", ".pyd", ".exe", ".sys", ".mui", ".nls", ".cat", ".pyc", ".ttf", ".tlb", ".manifest"}

# A program that looks for these files/keys is checking whether it runs inside a virtual machine.
VM_MARKERS = ("vboxguest", "vboxmouse", "vboxsf", "vboxvideo", "vboxservice", "vboxtray",
              "virtualbox", "vmware", "vmtools", "vmmouse", "qemu")

# System noise: Windows maintenance, Defender, shell caches, PyInstaller unpacking.
# Paths are compared in lower case. Use --exclude on the command line to add more.
NOISE_PREFIXES = [
    "c:\\windows\\prefetch\\", "c:\\windows\\servicing\\", "c:\\windows\\winsxs\\",
    "c:\\windows\\logs\\", "c:\\windows\\appcompat\\", "c:\\windows\\softwaredistribution\\",
    "c:\\windows\\system32\\config\\", "c:\\windows\\system32\\winevt\\",
    "c:\\windows\\system32\\catroot2\\", "c:\\programdata\\microsoft\\",
    "c:\\system volume information\\",
]
NOISE_PARTS = [
    "\\appdata\\local\\temp\\_mei",        # PyInstaller unpacks itself here
    "\\appdata\\local\\microsoft\\", "\\appdata\\local\\packages\\",
    "\\appdata\\roaming\\microsoft\\", "\\ntuser.dat", "\\$extend\\", "\\$mft", "\\$logfile",
    "\\$volume", "\\$bitmap", "\\$secure", "\\pagefile.sys", "\\__pycache__\\",
]

TIME_RE = re.compile(r"(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d+))?\s*([AaPp][Mm])?")
PARENT_RE = re.compile(r"Parent PID:\s*(\d+)")
COMMAND_RE = re.compile(r"Command line:\s*(.*?)(?:,\s*Current directory:|$)", re.S)
TARGET_RE = re.compile(r"FileName:\s*(.+)$", re.S)
OPEN_RESULT_RE = re.compile(r"OpenResult:\s*(\w+)")


@dataclass(slots=True)
class Event:
    id: str             # E0000123 = row 123 of trace.csv
    seconds: float      # time of day in seconds (grows past 86400 after midnight)
    time_text: str      # the time exactly as Procmon wrote it
    process_name: str
    pid: int
    operation: str
    path: str
    result: str
    detail: str


def parse_time(text):
    """'9:32:54.9862668 AM' -> seconds since midnight (float). None if unreadable."""
    m = TIME_RE.search(text or "")
    if not m:
        return None
    hours, minutes, seconds = int(m.group(1)), int(m.group(2)), int(m.group(3))
    fraction = float("0." + m.group(4)) if m.group(4) else 0.0
    marker = (m.group(5) or "").upper()
    if marker == "PM" and hours < 12:
        hours += 12
    if marker == "AM" and hours == 12:
        hours = 0
    return hours * 3600 + minutes * 60 + seconds + fraction


# Places where a program makes itself start later: never treated as noise, even inside excluded folders.
PERSISTENCE_FILE_PARTS = ("\\start menu\\programs\\startup\\", "\\system32\\tasks\\")


def is_persistence_file(path):
    p = ntpath.normcase(path or "")
    return any(part in p for part in PERSISTENCE_FILE_PARTS)


def is_noise(path, extra=()):
    """True if the path is system noise we ignore (Windows rules: not case sensitive)."""
    p = ntpath.normcase(path or "")
    if is_persistence_file(p):
        return False
    if any(p.startswith(prefix) for prefix in NOISE_PREFIXES):
        return True
    return any(part in p for part in list(NOISE_PARTS) + [ntpath.normcase(e) for e in extra])


def is_vm_marker(path):
    """True if the path looks like a virtual-machine marker (VirtualBox, VMware...)."""
    p = (path or "").lower()
    return any(m in p for m in VM_MARKERS)


def is_read_noise(path):
    """Reads we do not keep: system folders and program/library files."""
    p = ntpath.normcase(path or "")
    return (any(p.startswith(x) for x in READ_SKIP_PREFIXES)
            or ntpath.splitext(p)[1] in READ_SKIP_EXT)


def is_network_op(operation):
    return operation.startswith(NET_PREFIXES)


def is_relevant(operation):
    return (operation in PROCESS_OPS or operation in (WRITE_OP, CREATE_OP, READ_OP)
            or operation in REG_OPS or is_network_op(operation)
            or operation.startswith(FILE_OPS_PREFIXES))


def open_result(detail):
    """For CreateFile: 'Created', 'Opened', 'Overwritten', 'Superseded'... or None."""
    m = OPEN_RESULT_RE.search(detail or "")
    return m.group(1) if m else None


def is_directory_create(detail):
    """CreateFile of a folder (not a file): 'Options: Directory ...' without 'Non-Directory File'."""
    d = detail or ""
    return "Directory" in d and "Non-Directory File" not in d


def read_events(csv_path, extra_exclude=()):
    """Yield the relevant events in file order.
    Reads, registry writes, network events and VM-marker probes are kept once per
    (process, operation, path): they are only listed in the report, never counted by volume."""
    previous = None
    day_offset = 0.0
    seen = set()
    with open(csv_path, newline="", encoding="utf-8-sig") as f:
        for row_number, row in enumerate(csv.DictReader(f), start=1):
            operation = row.get("Operation") or ""
            path = row.get("Path") or ""
            probe = operation not in PROCESS_OPS and is_vm_marker(path)
            if not probe and not is_relevant(operation):
                continue
            detail = row.get("Detail") or ""
            if not probe and operation == CREATE_OP and (open_result(detail) not in CREATE_RESULTS
                                                         or is_directory_create(detail)):
                continue
            try:
                pid = int(row.get("PID") or "")
            except ValueError:
                continue
            file_op = operation in (WRITE_OP, CREATE_OP, READ_OP) or operation.startswith(FILE_OPS_PREFIXES)
            if not probe and file_op and is_noise(path, extra_exclude):
                continue
            if not probe and operation == READ_OP and is_read_noise(path):
                continue
            if probe or operation == READ_OP or operation in REG_OPS or is_network_op(operation):
                key = (pid, operation, ntpath.normcase(path))
                if key in seen:
                    continue
                seen.add(key)
            time_text = row.get("Time of Day") or ""
            seconds = parse_time(time_text)
            if seconds is None:
                seconds = previous if previous is not None else 0.0
            seconds += day_offset
            if previous is not None and seconds < previous - 43200:   # passed midnight
                day_offset += 86400
                seconds += 86400
            previous = seconds
            yield Event("E%07d" % row_number, seconds, time_text,
                        row.get("Process Name") or "", pid, operation, path,
                        row.get("Result") or "", detail)


# ---- small readers for the Detail column ----
def parent_pid(detail):
    m = PARENT_RE.search(detail or "")
    return int(m.group(1)) if m else None


def command_line(detail):
    m = COMMAND_RE.search(detail or "")
    return m.group(1).strip() if m else ""


def rename_target(detail):
    """New name of a rename ('FileName: C:\\tests\\doc_01.bak'), or None."""
    m = TARGET_RE.search(detail or "")
    return m.group(1).strip() if m else None


DELETE_FLAG_RE = re.compile(r"\bFILE_DISPOSITION_DELETE\b")


def is_delete(detail):
    """True if a SetDisposition* event deletes the file. Windows writes it two ways:
      - SetDispositionInformationFile : 'Delete: True'
      - SetDispositionInformationEx   : 'Flags: FILE_DISPOSITION_DELETE, ...'  (os.remove on Windows 10/11)
    'FILE_DISPOSITION_DO_NOT_DELETE' is a different flag and does not count."""
    d = detail or ""
    return "Delete: True" in d or bool(DELETE_FLAG_RE.search(d))
