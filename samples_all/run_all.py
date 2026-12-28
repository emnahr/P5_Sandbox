"""Lance les échantillons avec host/pilot.py et résume les verdicts.

python run_all.py               tous
python run_all.py tree orphan   seulement ceux-là
idle + noise : utiliser run_batch.py --set samples_external idle
"""
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOST = HERE.parent / "host"
NONE, SUS, INC = "no suspicious activity observed", "suspect", "inconclusive"
SEED = ["--seed", "12"]

# nom: (verdict prévu, options du pilote)
CASES = {
    "benign": (NONE, []), "rotation": (NONE, []), "rename30": (SUS, []),
    "tree": (SUS, []), "cmdchild": (SUS, []), "orphan": (SUS, []),
    "slow": (INC, []), "create50": (NONE, []), "waits_input": (SUS, []),
    "other_folder": (SUS, []), "rewrite_existing": (SUS, SEED),
    "delete_seeded": (SUS, SEED), "delete_own": (NONE, []),
    "slow_drip": (SUS, SEED), "under_threshold": (NONE, SEED),
    "copy_encrypt": (NONE, SEED), "move_away": (NONE, SEED),
    "registry": (NONE, []), "local_network": (NONE, []),
    "many_children": (NONE, []), "wait_click": (INC + " | " + SUS, []),
    "scheduled_task": (NONE, []), "vm_detect": (NONE, []),
    "drop_exe": (SUS, []), "append_existing": (SUS, SEED),
    "second_run": (NONE, []), "self_delete": (NONE, []),
    "excluded_folder": (NONE, []),
}


def run(name, options):
    exe = HERE / "dist" / f"{name}.exe"
    if not exe.exists():
        return "exe absent"
    process = subprocess.Popen(
        [sys.executable, "-u", str(HOST / "pilot.py"), str(exe),
         "--limit", {"slow": "30", "scheduled_task": "240"}.get(name, "90")] + options,
        cwd=HOST, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors="replace")
    verdict = "pas de verdict"
    for line in process.stdout:
        print("   ", line, end="", flush=True)
        found = re.search(r"analysis:\s*(.+?)(?:\s*\(confidence.*)?$", line.strip())
        if found:
            verdict = found.group(1)
    process.wait()
    return verdict


def main():
    names = sys.argv[1:] or list(CASES)
    unknown = [n for n in names if n not in CASES]
    if unknown:
        sys.exit("Inconnu : " + ", ".join(unknown))
    rows = ["| Cas | Prévu | Obtenu | Identique |", "|---|---|---|---|"]
    for name in names:
        print(f"=== {name}", flush=True)
        expected, options = CASES[name]
        got = run(name, options)
        same = "oui" if got in expected.split(" | ") else "NON"
        rows.append(f"| {name} | {expected.replace('|', 'ou')} | {got} | {same} |")
        (HERE / "summary.md").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print("\n".join(rows))


if __name__ == "__main__":
    main()


