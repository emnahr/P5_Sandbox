# Analysis report: tree_20261228_192331

Sample: `C:\sample\tree.exe`

## Verdict: suspect (confidence: high)

- 30 files were renamed with a different extension by the sample's tree (threshold 10)
- the changes came in a burst: up to 30 files within 5 seconds

Evidence (row numbers in trace.csv): E0136577, E0136790, E0137159, E0137271, E0137298, E0137489, E0137809, E0137992, E0138154, E0138173 ... (30 events in total)

## Observation

- Root PID (from meta.json): 4360
- Time limit: 90 s, reached: False
- Trace exported: True

## Process tree (from the Parent PID links)

- PID 4360 `tree.exe` (parent 4212, started E0029692)
  - PID 4444 `tree.exe` (parent 4360, started E0042578)
    - PID 4280 `tree.exe` (parent 4444, started E0067162)
      - PID 4684 `tree.exe` (parent 4280, started E0078262)
        - PID 4216 `tree.exe` (parent 4684, started E0099520)
          - PID 4080 `tree.exe` (parent 4216, started E0112343)

## File activity (per process)

| Process | PID | In tree | Action | Count | First event | Last event |
|---|---|---|---|---|---|---|
| tree.exe | 4444 | yes | create | 1 | E0066895 (8:28:59.1703350 PM) | E0066895 (8:28:59.1703350 PM) |
| tree.exe | 4444 | yes | write | 3 | E0066902 (8:28:59.1709834 PM) | E0153284 (8:29:14.3125035 PM) |
| tree.exe | 4684 | yes | write | 5 | E0098988 (8:29:05.4838596 PM) | E0147080 (8:29:13.6246759 PM) |
| tree.exe | 4684 | yes | create | 1 | E0099023 (8:29:05.5092365 PM) | E0099023 (8:29:05.5092365 PM) |
| tree.exe | 4080 | yes | write | 92 | E0131566 (8:29:11.2784025 PM) | E0140932 (8:29:12.9317142 PM) |
| tree.exe | 4080 | yes | create | 30 | E0131618 (8:29:11.2854589 PM) | E0136198 (8:29:12.2281198 PM) |
| tree.exe | 4080 | yes | rename | 30 | E0136577 (8:29:12.2650213 PM) | E0140761 (8:29:12.8774573 PM) |
| VBoxService.exe | 1252 | NO | write | 2058 | E0000158 (8:28:46.3780959 PM) | E0171062 (8:29:18.4158438 PM) |
| System | 4 | NO | write | 61 | E0023757 (8:28:50.3732988 PM) | E0159528 (8:29:15.4675088 PM) |
| Registry | 104 | NO | write | 31 | E0042256 (8:28:54.0197278 PM) | E0050580 (8:28:56.5657108 PM) |
| python.exe | 4212 | NO | write | 26 | E0011612 (8:28:48.4345300 PM) | E0169555 (8:29:18.1864967 PM) |
| svchost.exe | 3148 | NO | write | 17 | E0134110 (8:29:11.6909028 PM) | E0135158 (8:29:11.9445364 PM) |
| svchost.exe | 3112 | NO | write | 3 | E0008591 (8:28:47.9966848 PM) | E0143547 (8:29:13.2415250 PM) |
| MsMpEng.exe | 3336 | NO | write | 2 | E0008556 (8:28:47.9918619 PM) | E0143499 (8:29:13.2364674 PM) |
| spoolsv.exe | 1016 | NO | write | 2 | E0090814 (8:29:03.9495953 PM) | E0106392 (8:29:06.8756758 PM) |
| lsass.exe | 836 | NO | write | 2 | E0090831 (8:29:03.9539645 PM) | E0090853 (8:29:03.9575664 PM) |
| svchost.exe | 3272 | NO | write | 2 | E0107031 (8:29:06.9585715 PM) | E0108855 (8:29:07.1397851 PM) |
| System | 4 | NO | create | 1 | E0000045 (8:28:46.3509172 PM) | E0000045 (8:28:46.3509172 PM) |

## Folders touched by the sample's tree

| Folder | created | written | overwritten | renamed | deleted |
|---|---|---|---|---|---|
| C:\SandboxTest\tree_4444 | 31 | 31 | 0 | 30 | 0 |
| C:\SandboxTruth | 1 | 69 | 0 | 0 | 0 |

## Not attributable to the sample

Seen in the VM but done by processes OUTSIDE the sample's tree. They do not count against the sample.

- PID 1252 `VBoxService.exe`: 0 renames, 0 deletions, 2058 writes (e.g. E0000158, E0000193, E0000221)
- PID 4 `System`: 0 renames, 0 deletions, 61 writes (e.g. E0000045, E0023757, E0042322)
- PID 104 `Registry`: 0 renames, 0 deletions, 31 writes (e.g. E0042256, E0042259, E0042262)
- PID 4212 `python.exe`: 0 renames, 0 deletions, 26 writes (e.g. E0011612, E0011639, E0031498)
- PID 3148 `svchost.exe`: 0 renames, 0 deletions, 17 writes (e.g. E0134110, E0134173, E0134415)

## Signals (inside the tree)

- Renames with an extension change: 30 (threshold 10)
- Existing files rewritten, overwritten or deleted: 0 (threshold 10)
- Existing files read: 1, new files created: 32 (copy rule thresholds 10 / 10)
- Existing files moved to another folder: 0 (threshold 10)
- Deletions of the sample's own program file: 0
- Persistence or security-tampering actions (counted in the verdict): 0
- Largest burst: 30 files within 5 s (threshold 10)
- Files created: 32
- Renames whose new name could not be read: 0

## Existing files touched by the sample's tree (listed even below the thresholds)

None.

## Renames by the sample's tree

- C:\SandboxTest\tree_4444\grandchild_00.dat -> C:\SandboxTest\tree_4444\grandchild_00.locked
- C:\SandboxTest\tree_4444\grandchild_01.dat -> C:\SandboxTest\tree_4444\grandchild_01.locked
- C:\SandboxTest\tree_4444\grandchild_02.dat -> C:\SandboxTest\tree_4444\grandchild_02.locked
- C:\SandboxTest\tree_4444\grandchild_03.dat -> C:\SandboxTest\tree_4444\grandchild_03.locked
- C:\SandboxTest\tree_4444\grandchild_04.dat -> C:\SandboxTest\tree_4444\grandchild_04.locked
- C:\SandboxTest\tree_4444\grandchild_05.dat -> C:\SandboxTest\tree_4444\grandchild_05.locked
- C:\SandboxTest\tree_4444\grandchild_06.dat -> C:\SandboxTest\tree_4444\grandchild_06.locked
- C:\SandboxTest\tree_4444\grandchild_07.dat -> C:\SandboxTest\tree_4444\grandchild_07.locked
- C:\SandboxTest\tree_4444\grandchild_08.dat -> C:\SandboxTest\tree_4444\grandchild_08.locked
- C:\SandboxTest\tree_4444\grandchild_09.dat -> C:\SandboxTest\tree_4444\grandchild_09.locked
- C:\SandboxTest\tree_4444\grandchild_10.dat -> C:\SandboxTest\tree_4444\grandchild_10.locked
- C:\SandboxTest\tree_4444\grandchild_11.dat -> C:\SandboxTest\tree_4444\grandchild_11.locked
- C:\SandboxTest\tree_4444\grandchild_12.dat -> C:\SandboxTest\tree_4444\grandchild_12.locked
- C:\SandboxTest\tree_4444\grandchild_13.dat -> C:\SandboxTest\tree_4444\grandchild_13.locked
- C:\SandboxTest\tree_4444\grandchild_14.dat -> C:\SandboxTest\tree_4444\grandchild_14.locked
- C:\SandboxTest\tree_4444\grandchild_15.dat -> C:\SandboxTest\tree_4444\grandchild_15.locked
- C:\SandboxTest\tree_4444\grandchild_16.dat -> C:\SandboxTest\tree_4444\grandchild_16.locked
- C:\SandboxTest\tree_4444\grandchild_17.dat -> C:\SandboxTest\tree_4444\grandchild_17.locked
- C:\SandboxTest\tree_4444\grandchild_18.dat -> C:\SandboxTest\tree_4444\grandchild_18.locked
- C:\SandboxTest\tree_4444\grandchild_19.dat -> C:\SandboxTest\tree_4444\grandchild_19.locked
- C:\SandboxTest\tree_4444\grandchild_20.dat -> C:\SandboxTest\tree_4444\grandchild_20.locked
- C:\SandboxTest\tree_4444\grandchild_21.dat -> C:\SandboxTest\tree_4444\grandchild_21.locked
- C:\SandboxTest\tree_4444\grandchild_22.dat -> C:\SandboxTest\tree_4444\grandchild_22.locked
- C:\SandboxTest\tree_4444\grandchild_23.dat -> C:\SandboxTest\tree_4444\grandchild_23.locked
- C:\SandboxTest\tree_4444\grandchild_24.dat -> C:\SandboxTest\tree_4444\grandchild_24.locked
- C:\SandboxTest\tree_4444\grandchild_25.dat -> C:\SandboxTest\tree_4444\grandchild_25.locked
- C:\SandboxTest\tree_4444\grandchild_26.dat -> C:\SandboxTest\tree_4444\grandchild_26.locked
- C:\SandboxTest\tree_4444\grandchild_27.dat -> C:\SandboxTest\tree_4444\grandchild_27.locked
- C:\SandboxTest\tree_4444\grandchild_28.dat -> C:\SandboxTest\tree_4444\grandchild_28.locked
- C:\SandboxTest\tree_4444\grandchild_29.dat -> C:\SandboxTest\tree_4444\grandchild_29.locked

## Other activity observed (listed, NOT part of the verdict)

- Registry writes/deletes (ordinary ones; persistence keys are judged separately): 0
- Network events: 0
- Looked for virtual-machine markers: 0

## Limits

- The whole disk is examined for the sample's tree, except a list of known system noise (Windows maintenance, Defender, PyInstaller's unpacking folder...): an action inside an excluded place is invisible.
- The verdict rests on file actions, process creation and a short list of persistence / security-tampering places (Run keys, services, scheduled tasks, Defender and UAC settings, Startup folder). Other registry writes, network activity and checks for a virtual machine are listed in the report but do not change the verdict.
- Persistence methods outside that list (WMI subscriptions, COM hijacking, DLL search-order tricks) are not recognised, and a FAILED attempt to write a persistence key is not counted.
- A process started by Windows (a scheduled task, a service) is attributed only if it runs the sample's program or a file the sample created; any other link is not visible.
- A file is 'existing' when the tree touches it without having created it itself in the trace.
- The copy rule (existing files read, as many new files created) can also match harmless programs that convert or back up files.
- A sample that detects the virtual machine, waits for a date, or acts only on a later launch can show nothing; running it several times (--runs) helps only for the last case.
- A sample that waits for a mouse click or a window, or that is slower than the time limit, ends 'inconclusive' when nothing was seen.
- A process that started before the trace began has no start event, so its place in the tree is unknown.
- A process is identified by its PID and its start order, because Windows reuses PIDs.
- The thresholds are conventions chosen for this project, not universal rules.
- 'No suspicious activity observed' is not a statement that the file is safe.
