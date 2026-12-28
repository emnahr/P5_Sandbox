"""
Tests for the analyzer, on FAKE traces. Run from the project folder:
    python -m unittest discover tests -v

Each test writes a small trace.csv in the same format as Procmon's export,
states the expected result in its docstring, then checks what the analyzer says.
"""
import csv
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "analyzer"))

import analyze   # noqa: E402
import detect    # noqa: E402

HEADER = ["Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"]
SAMPLE = r"C:\sample\x.exe"
ENV = "Environment: ; =C:=C:\\Windows\\System32; ALLUSERSPROFILE=C:\\ProgramData; USERNAME=Sarah"
CREATE_DETAIL = ("Desired Access: Generic Write, Disposition: Create, Options: Synchronous IO Non-Alert, "
                 "Non-Directory File, Attributes: N, ShareMode: None, AllocationSize: 0, OpenResult: Created")


class Trace:
    """Builds a fake trace.csv, one event per call, one tenth of a second apart."""
    def __init__(self):
        self.rows = []
        self.t = 10 * 3600.0     # 10:00:00 AM

    def _stamp(self):
        s = self.t
        self.t += 0.1
        h, rest = divmod(s, 3600)
        m, sec = divmod(rest, 60)
        return "%d:%02d:%09.6f AM" % (h, m, sec)

    def _row(self, name, pid, op, path, detail, result="SUCCESS"):
        self.rows.append([self._stamp(), name, str(pid), op, path, result, detail])

    def noise(self, n=3):
        for _ in range(n):
            self._row("Explorer.EXE", 4700, "ReadFile", r"C:\Windows\a.dll", "Offset: 0")

    def start(self, pid, ppid, name="x.exe", cmd=SAMPLE):
        self._row(name, pid, "Process Start", "",
                  "Parent PID: %d, Command line: %s, Current directory: C:\\sample\\, %s" % (ppid, cmd, ENV))

    def exit(self, pid, name="x.exe"):
        self._row(name, pid, "Process Exit", "", "Exit Status: 0")

    def create(self, pid, name, path):
        self._row(name, pid, "CreateFile", path, CREATE_DETAIL)

    def rename(self, pid, name, old, new, gap=0.01):
        self._row(name, pid, "SetRenameInformationFile", old, "ReplaceIfExists: False, FileName: " + new)
        self.t += gap - 0.1

    def delete(self, pid, name, path):
        self._row(name, pid, "SetDispositionInformationFile", path, "Delete: True")

    def delete_ex(self, pid, name, path, flags="FILE_DISPOSITION_DELETE, FILE_DISPOSITION_POSIX_SEMANTICS"):
        self._row(name, pid, "SetDispositionInformationEx", path, "Flags: " + flags)

    def read(self, pid, name, path):
        self._row(name, pid, "ReadFile", path, "Offset: 0, Length: 4,096")

    def reg(self, pid, name, op, path, result="SUCCESS"):
        self._row(name, pid, op, path, "Type: REG_SZ, Length: 20", result)

    def net(self, pid, name, path, op="TCP Connect"):
        self._row(name, pid, op, path, "Length: 0, mss: 1460")

    def probe(self, pid, name, path):
        self._row(name, pid, "CreateFile", path, "Desired Access: Read Attributes, Disposition: Open", "NAME NOT FOUND")

    def write(self, pid, name, path):
        self._row(name, pid, "WriteFile", path, "Offset: 0, Length: 11")

    def save(self, folder):
        path = os.path.join(folder, "trace.csv")
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(HEADER)
            w.writerows(self.rows)
        return path


def meta(root_pid, **over):
    base = {"sample": SAMPLE, "root_pid": root_pid, "timed_out": False, "csv_ok": True,
            "out_dir": r"C:\out", "notes": []}
    base.update(over)
    return base


def renames30(tr, pid, name="x.exe", folder=r"C:\tests", gap=0.01, create_first=True):
    for i in range(30):
        old = folder + r"\doc_%02d.txt" % i
        if create_first:
            tr.create(pid, name, old)
    for i in range(30):
        tr.rename(pid, name, folder + r"\doc_%02d.txt" % i, folder + r"\doc_%02d.bak" % i, gap)


class AnalyzerTests(unittest.TestCase):
    def run_case(self, tr, m, extra=()):
        with tempfile.TemporaryDirectory() as d:
            return analyze.analyze(m, tr.save(d), detect.Thresholds(), "test", extra)

    def test_professor_case_100_110_900(self):
        """Sample 100 -> child 110. PID 900 is OUTSIDE the tree and does 30 renames.
        Expected: 0 attributed to the sample, 30 not attributable, nothing suspicious."""
        tr = Trace(); tr.noise()
        tr.start(100, 4); tr.start(110, 100)
        tr.start(900, 4, "other.exe", r"C:\other\other.exe")
        renames30(tr, 900, "other.exe")
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "no suspicious activity observed")
        self.assertEqual(r["signals"]["renames_in_tree"], 0)
        outside = r["not_attributable"][0]
        self.assertEqual((outside["pid"], outside["renames"]), (900, 30))

    def test_pyinstaller_shape_child_renames(self):
        """launcher 1780 -> root 2272 -> child 2464 which does the 30 renames: suspect."""
        tr = Trace(); tr.noise()
        tr.start(2272, 1780); tr.start(2464, 2272)
        renames30(tr, 2464)
        r = self.run_case(tr, meta(2272))
        self.assertEqual(r["verdict"], "suspect")
        self.assertEqual(r["confidence"], "high")
        self.assertEqual(len(r["evidence_event_ids"]), 30)
        self.assertEqual([p["pid"] for p in r["process_tree"]], [2272, 2464])   # 1780 is not in the tree
        self.assertEqual(r["not_attributable"], [])
        self.assertEqual(r["signals"]["existing_touched"], 0)      # the files were created by the tree itself

    def test_root_exits_before_child_acts(self):
        """The parent can exit first: the child is still in the tree."""
        tr = Trace()
        tr.start(2272, 1780); tr.start(2464, 2272); tr.exit(2272)
        renames30(tr, 2464)
        self.assertEqual(self.run_case(tr, meta(2272))["verdict"], "suspect")

    def test_pid_reuse_is_a_different_process(self):
        """PID 2464 exits, then Windows gives 2464 to an unrelated process that renames 30 files.
        Expected: not attributable (it is the second start of that PID)."""
        tr = Trace()
        tr.start(2272, 1780); tr.start(2464, 2272); tr.exit(2464)
        tr.start(2464, 1780, "intruder.exe", r"C:\other\intruder.exe")
        renames30(tr, 2464, "intruder.exe")
        r = self.run_case(tr, meta(2272))
        self.assertEqual(r["verdict"], "no suspicious activity observed")
        self.assertEqual(r["not_attributable"][0]["renames"], 30)

    def test_benign_new_files_and_small_rename(self):
        """Creates and writes 50 NEW files, renames 5 without changing the extension: nothing suspicious."""
        tr = Trace(); tr.start(100, 4)
        for i in range(50):
            tr.create(100, "x.exe", r"C:\tests\new_%02d.txt" % i)
            tr.write(100, "x.exe", r"C:\tests\new_%02d.txt" % i)
        for i in range(5):
            tr.rename(100, "x.exe", r"C:\tests\a%d.txt" % i, r"C:\tests\b%d.txt" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "no suspicious activity observed")
        self.assertEqual(r["signals"]["created_files"], 50)

    def test_any_folder_not_only_the_test_folder(self):
        """The sample works in C:\\Users\\Public\\data, not in C:\\tests: still suspect."""
        tr = Trace(); tr.start(100, 4)
        renames30(tr, 100, folder=r"C:\Users\Public\data")
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")
        self.assertEqual(r["folders_touched"][0]["folder"], r"C:\Users\Public\data")

    def test_existing_files_rewritten(self):
        """12 files the sample never created are rewritten: suspect (S2)."""
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.write(100, "x.exe", r"D:\docs\report_%02d.docx" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")
        self.assertEqual(r["signals"]["existing_touched"], 12)

    def test_many_existing_files_deleted(self):
        """12 files the sample never created are deleted: suspect (S2)."""
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.delete(100, "x.exe", r"C:\tests\old_%02d.txt" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")

    def test_deletion_written_as_disposition_ex_flag(self):
        """Windows 10/11 writes os.remove as SetDispositionInformationEx with FILE_DISPOSITION_DELETE
        (no 'Delete: True'). 12 existing files deleted that way: suspect."""
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.delete_ex(100, "x.exe", r"C:\tests\seed_%02d.txt" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")
        self.assertEqual(r["signals"]["existing_touched"], 12)

    def test_do_not_delete_flag_and_below_threshold(self):
        """'FILE_DISPOSITION_DO_NOT_DELETE' is not a deletion; 9 real deletions are under the threshold."""
        tr = Trace(); tr.start(100, 4)
        for i in range(20):
            tr.delete_ex(100, "x.exe", r"C:\tests\keep_%02d.txt" % i, flags="FILE_DISPOSITION_DO_NOT_DELETE")
        for i in range(9):
            tr.delete_ex(100, "x.exe", r"C:\tests\gone_%02d.txt" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "no suspicious activity observed")
        self.assertEqual(r["signals"]["existing_touched"], 9)

    def test_file_it_created_and_deleted_is_not_an_existing_file(self):
        """A temporary file the sample creates then deletes does not count as an existing file."""
        tr = Trace(); tr.start(100, 4)
        for i in range(15):
            tr.create(100, "x.exe", r"C:\tests\tmp_%02d.tmp" % i)
            tr.delete(100, "x.exe", r"C:\tests\tmp_%02d.tmp" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "no suspicious activity observed")

    def test_system_noise_and_collector_output_are_ignored(self):
        """30 writes to a Prefetch file and to the collector's output folder: ignored."""
        tr = Trace(); tr.start(100, 4)
        for i in range(30):
            tr.write(100, "x.exe", r"C:\Windows\Prefetch\X%02d.pf" % i)
            tr.write(100, "x.exe", r"C:\out\trace%02d.pml" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "no suspicious activity observed")
        self.assertEqual(r["signals"]["existing_touched"], 0)

    def test_extra_exclude_option(self):
        """The same 12 rewrites become invisible when their folder is excluded on the command line."""
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.write(100, "x.exe", r"D:\cache\f%02d.bin" % i)
        r = self.run_case(tr, meta(100), extra=[r"\cache\\"[:-1]])
        self.assertEqual(r["verdict"], "no suspicious activity observed")

    def test_slow_renames_medium_confidence(self):
        """12 renames spread over 60 seconds: volume without a burst -> suspect, medium."""
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.rename(100, "x.exe", r"C:\tests\f%d.txt" % i, r"C:\tests\f%d.locked" % i, gap=5.0)
        r = self.run_case(tr, meta(100))
        self.assertEqual((r["verdict"], r["confidence"]), ("suspect", "medium"))

    def test_time_limit_without_signal_is_inconclusive(self):
        tr = Trace(); tr.start(100, 4); tr.noise()
        self.assertEqual(self.run_case(tr, meta(100, timed_out=True))["verdict"], "inconclusive")

    def test_failed_export_is_inconclusive(self):
        tr = Trace(); tr.start(100, 4)
        self.assertEqual(self.run_case(tr, meta(100, csv_ok=False))["verdict"], "inconclusive")

    def test_root_start_missing_is_inconclusive(self):
        tr = Trace(); tr.noise()
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "inconclusive")
        self.assertEqual(r["process_tree"], [])

    def test_command_line_picks_the_right_start_when_pid_is_reused(self):
        """Root PID 100 appears twice; the start whose command line names the sample is the root."""
        tr = Trace()
        tr.start(100, 4, "old.exe", r"C:\other\old.exe"); tr.exit(100, "old.exe")
        tr.start(100, 4); tr.start(110, 100)
        renames30(tr, 110)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")
        self.assertEqual([p["name"] for p in r["process_tree"]], ["x.exe", "x.exe"])

    def test_quiet_outsiders_are_not_listed(self):
        """An outside process with 3 writes is not listed; one with a rename is."""
        tr = Trace(); tr.start(100, 4)
        tr.start(300, 4, "quiet.exe", r"C:\q.exe"); tr.start(400, 4, "busy.exe", r"C:\b.exe")
        for i in range(3):
            tr.write(300, "quiet.exe", r"C:\tests\q%d.txt" % i)
        tr.rename(400, "busy.exe", r"C:\tests\a.txt", r"C:\tests\a.bak")
        r = self.run_case(tr, meta(100))
        self.assertEqual([n["pid"] for n in r["not_attributable"]], [400])

    # ---------------- gaps found by independent samples ----------------
    def test_copy_pattern_existing_read_new_created(self):
        """copy_encrypt: reads 12 existing documents and creates 12 new files from them: suspect."""
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.read(100, "x.exe", r"D:\docs\file%02d.txt" % i)
            tr.create(100, "x.exe", r"D:\docs\file%02d.txt.enc" % i)
            tr.write(100, "x.exe", r"D:\docs\file%02d.txt.enc" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")
        self.assertEqual((r["signals"]["existing_read"], r["signals"]["created_files"], r["signals"]["copy_name_pairs"]), (12, 12, 12))

    def test_creating_files_while_reading_system_files_is_harmless(self):
        """50 new files, but the only reads are system libraries and the program itself: not the copy pattern."""
        tr = Trace(); tr.start(100, 4)
        for i in range(30):
            tr.read(100, "x.exe", r"C:\Windows\System32\lib%02d.dll" % i)
        tr.read(100, "x.exe", r"C:\sample\x.exe")
        for i in range(50):
            tr.create(100, "x.exe", r"C:\tests\n%02d.txt" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "no suspicious activity observed")
        self.assertEqual(r["signals"]["existing_read"], 0)

    def test_reading_files_it_created_itself_is_not_a_copy(self):
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.create(100, "x.exe", r"C:\tests\a%02d.txt" % i)
            tr.read(100, "x.exe", r"C:\tests\a%02d.txt" % i)
        for i in range(12):
            tr.create(100, "x.exe", r"C:\tests\b%02d.txt" % i)
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "no suspicious activity observed")

    def test_existing_files_moved_to_another_folder(self):
        """move_away: 12 existing files moved to C:\\hidden with the SAME extension: suspect."""
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.rename(100, "x.exe", r"C:\tests\doc%02d.txt" % i, r"C:\hidden\doc%02d.txt" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")
        self.assertEqual((r["signals"]["moved_existing"], r["signals"]["renames_ext_changed"]), (12, 0))

    def test_moving_files_it_created_is_not_flagged(self):
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.create(100, "x.exe", r"C:\tests\doc%02d.txt" % i)
            tr.rename(100, "x.exe", r"C:\tests\doc%02d.txt" % i, r"C:\other\doc%02d.txt" % i)
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "no suspicious activity observed")

    def test_sample_deletes_its_own_program(self):
        """self_delete: one deletion is enough when it is the sample's own .exe."""
        tr = Trace(); tr.start(100, 4)
        tr.delete_ex(100, "x.exe", SAMPLE)
        r = self.run_case(tr, meta(100))
        self.assertEqual((r["verdict"], r["confidence"]), ("suspect", "medium"))
        self.assertEqual(r["signals"]["self_deleted"], 1)

    def test_deleting_one_other_file_is_not_suspicious(self):
        tr = Trace(); tr.start(100, 4)
        tr.delete_ex(100, "x.exe", r"C:\tests\old.txt")
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "no suspicious activity observed")

    def test_scheduled_task_runs_the_sample_program_again(self):
        """scheduled_task: Windows (svchost) starts the sample's exe later; its child renames 30 files.
        The process is not a child of the sample, but it runs the sample's program: attributed."""
        tr = Trace(); tr.start(100, 4)
        tr.start(800, 700, "x.exe", SAMPLE + " --task")      # parent 700 = the Windows task service
        tr.start(810, 800, "x.exe", SAMPLE + " --task")
        renames30(tr, 810)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")
        related = [p for p in r["process_tree"] if p["related_via"]]
        self.assertEqual([p["pid"] for p in related], [800])

    def test_collector_command_line_mentions_sample_but_is_not_related(self):
        """The collector's own command line contains the sample path as an ARGUMENT: it must not be attributed."""
        tr = Trace(); tr.start(100, 4)
        tr.start(500, 4, "python.exe", r"python.exe C:\tools\collector.py C:\sample\x.exe --limit 30")
        renames30(tr, 500, "python.exe")
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "no suspicious activity observed")
        self.assertEqual(r["not_attributable"][0]["pid"], 500)

    def test_second_launch_of_the_sample_is_attributed(self):
        """second_run: the first launch does nothing, the second (same program, started by the collector) renames files."""
        tr = Trace(); tr.start(100, 4); tr.exit(100)
        tr.start(200, 4); tr.start(210, 200)
        renames30(tr, 210)
        r = self.run_case(tr, meta(100, root_pids=[100, 200]))
        self.assertEqual(r["verdict"], "suspect")

    def test_script_created_by_the_sample_and_run_by_another_process(self):
        tr = Trace(); tr.start(100, 4)
        tr.create(100, "x.exe", r"C:\tests\evil.bat")
        tr.start(900, 700, "powershell.exe", r"powershell.exe -File C:\tests\evil.bat")
        renames30(tr, 900, "powershell.exe")
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")

    def test_ordinary_registry_network_and_vm_checks_are_listed_not_judged(self):
        """An ordinary key (application settings), a connection and a VM check: listed, verdict unchanged."""
        tr = Trace(); tr.start(100, 4)
        tr.reg(100, "x.exe", "RegSetValue", r"HKCU\Software\MyApp\Settings\mode")
        tr.reg(100, "x.exe", "RegDeleteKey", r"HKCU\Software\MyApp")
        tr.net(100, "x.exe", "127.0.0.1:50000 -> 127.0.0.1:8080")
        tr.probe(100, "x.exe", r"C:\Windows\System32\drivers\VBoxMouse.sys")
        tr.probe(777, "svchost.exe", r"C:\Windows\System32\drivers\VBoxGuest.sys")    # not the sample
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "no suspicious activity observed")
        s, o = r["signals"], r["other_activity"]
        self.assertEqual((s["registry_writes"], s["network_events"], s["vm_probes"], s["persistence_actions"]), (2, 1, 1, 0))
        self.assertTrue(o["vm_probes"][0].endswith("VBoxMouse.sys"))

    # ---------------- persistence and security tampering (S7) ----------------
    def test_run_key_written_by_the_sample_is_suspect(self):
        """A virus that creates its own Run key: suspect on a single write."""
        tr = Trace(); tr.start(100, 4)
        tr.reg(100, "x.exe", "RegSetValue", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\updater")
        r = self.run_case(tr, meta(100))
        self.assertEqual((r["verdict"], r["confidence"]), ("suspect", "medium"))
        self.assertTrue(any("persistence" in x for x in r["reasons"]))
        self.assertEqual(len(r["evidence_event_ids"]), 1)

    def test_runonce_services_and_defender_exclusion_are_suspect(self):
        for key in (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\x",
                    r"HKLM\SYSTEM\CurrentControlSet\Services\evilsvc\ImagePath",
                    r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\sample",
                    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware",
                    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe\Debugger"):
            tr = Trace(); tr.start(100, 4)
            tr.reg(100, "x.exe", "RegSetValue", key)
            self.assertEqual(self.run_case(tr, meta(100))["verdict"], "suspect", key)

    def test_persistence_key_written_by_another_process_is_not_counted(self):
        tr = Trace(); tr.start(100, 4)
        tr.reg(4700, "Explorer.EXE", "RegSetValue", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\other")
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "no suspicious activity observed")

    def test_failed_write_or_a_delete_of_a_run_key_is_not_counted(self):
        tr = Trace(); tr.start(100, 4)
        tr.reg(100, "x.exe", "RegSetValue", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\a", result="ACCESS DENIED")
        tr.reg(100, "x.exe", "RegDeleteValue", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\b")
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "no suspicious activity observed")

    def test_opening_an_existing_key_with_regcreatekey_is_not_persistence(self):
        """Programs call RegCreateKey just to open keys; only a NEWLY created key counts."""
        key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
        tr = Trace(); tr.start(100, 4)
        tr._row("x.exe", 100, "RegCreateKey", key, "Desired Access: All Access, Disposition: REG_OPENED_EXISTING_KEY")
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "no suspicious activity observed")
        tr = Trace(); tr.start(100, 4)
        tr._row("x.exe", 100, "RegCreateKey", key + r"\evil", "Desired Access: All Access, Disposition: REG_CREATED_NEW_KEY")
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "suspect")

    def test_file_dropped_in_the_startup_folder_is_suspect(self):
        """The Startup folder sits inside AppData\\Roaming\\Microsoft, which is otherwise ignored as noise."""
        tr = Trace(); tr.start(100, 4)
        tr.create(100, "x.exe", r"C:\Users\Sarah\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk")
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "suspect")

    def test_scheduled_task_creation_by_a_child_process(self):
        tr = Trace(); tr.start(100, 4)
        tr.start(110, 100, "schtasks.exe", r"schtasks.exe /create /tn upd /tr C:\sample\x.exe /sc onlogon")
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "suspect")
        tr = Trace(); tr.start(100, 4)
        tr.start(110, 100, "schtasks.exe", r"schtasks.exe /query")
        self.assertEqual(self.run_case(tr, meta(100))["verdict"], "no suspicious activity observed")

    def test_shadow_copy_deletion_is_suspect(self):
        tr = Trace(); tr.start(100, 4)
        tr.start(110, 100, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet")
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "suspect")
        self.assertTrue(any("shadow" in x for x in r["other_activity"]["persistence"]))

    def test_below_threshold_files_are_listed_and_explained(self):
        """under_threshold: 9 existing files rewritten: no verdict change, but the 9 files and a reason appear."""
        tr = Trace(); tr.start(100, 4)
        for i in range(9):
            tr.write(100, "x.exe", r"C:\tests\keep%02d.txt" % i)
        r = self.run_case(tr, meta(100))
        self.assertEqual(r["verdict"], "no suspicious activity observed")
        self.assertEqual(len(r["other_activity"]["existing_files_touched"]), 9)
        self.assertTrue(any("below the thresholds" in x for x in r["reasons"]))

    def test_two_signals_give_high_confidence(self):
        tr = Trace(); tr.start(100, 4)
        for i in range(12):
            tr.write(100, "x.exe", r"C:\tests\w%02d.txt" % i)
        for i in range(12):
            tr.rename(100, "x.exe", r"C:\tests\m%02d.txt" % i, r"C:\away\m%02d.txt" % i, gap=3.0)
        r = self.run_case(tr, meta(100))
        self.assertEqual((r["verdict"], r["confidence"]), ("suspect", "high"))

    def test_command_line_end_to_end(self):
        """Run the real command line on a run folder and check the files it writes."""
        tr = Trace(); tr.start(2272, 1780); tr.start(2464, 2272); renames30(tr, 2464)
        with tempfile.TemporaryDirectory() as d:
            tr.save(d)
            with open(os.path.join(d, "meta.json"), "w") as f:
                json.dump(meta(2272), f)
            sys.argv = ["analyze.py", d]
            self.assertEqual(analyze.main(), 0)
            self.assertTrue(os.path.isfile(os.path.join(d, "report.md")))
            with open(os.path.join(d, "report.json"), encoding="utf-8") as f:
                self.assertEqual(json.load(f)["verdict"], "suspect")


if __name__ == "__main__":
    unittest.main()
