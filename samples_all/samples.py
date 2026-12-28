"""Échantillons INOFFENSIFS pour tester un bac à sable (P5).

Ils ne touchent qu'à des fichiers factices qu'ils créent eux-mêmes.
Pas de réseau, pas de registre, pas de persistance.

Exe    : le nom du fichier choisit le scénario (tree.exe -> tree)
Script : python samples.py <scénario>
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

TEST_DIR = Path(os.environ.get("SANDBOX_TEST_DIR", r"C:\SandboxTest"))
TRUTH_DIR = Path(os.environ.get("SANDBOX_TRUTH_DIR", r"C:\SandboxTruth"))
SLOW_SECONDS = int(os.environ.get("SANDBOX_SLOW_S", "120"))
FROZEN = getattr(sys, "frozen", False)


def truth(scenario, role, action, target=""):
    """Vérité terrain, écrite HORS du dossier surveillé."""
    TRUTH_DIR.mkdir(parents=True, exist_ok=True)
    line = {"time": time.time(), "role": role, "pid": os.getpid(),
            "ppid": os.getppid(), "action": action, "target": str(target)}
    with open(TRUTH_DIR / f"{scenario}.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(line) + "\n")


def create(scn, role, folder, count, ext):
    files = []
    for i in range(count):
        p = folder / f"{role}_{i:02d}{ext}"
        p.write_text("donnee factice\n", encoding="utf-8")
        truth(scn, role, "create", p)
        files.append(p)
    return files


def rename(scn, role, files, ext):
    for p in files:
        new = p.with_suffix(ext)
        p.rename(new)
        truth(scn, role, "rename", f"{p} -> {new}")


def spawn(scn, role, folder):
    cmd = [sys.executable] if FROZEN else [sys.executable, __file__, scn]
    cmd += ["--role", role, "--dir", str(folder)]
    # exe --onefile : l'enfant doit avoir son propre dossier temporaire
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
    child = subprocess.Popen(cmd, env=env)
    truth(scn, "parent", "spawn", f"{role} pid={child.pid}")
    return child


def benign(scn, role, folder):
    note = create(scn, role, folder, 1, ".txt")[0]
    with open(note, "a", encoding="utf-8") as f:
        f.write("deuxieme ligne\n")
    truth(scn, role, "modify", note)


def rotation(scn, role, folder):
    rename(scn, role, create(scn, role, folder, 3, ".log"), ".bak")


def rename30(scn, role, folder):
    rename(scn, role, create(scn, role, folder, 30, ".dat"), ".locked")


def tree(scn, role, folder):
    if role == "root":
        spawn(scn, "child", folder).wait()
    elif role == "child":
        create(scn, role, folder, 1, ".txt")
        spawn(scn, "grandchild", folder).wait()
    else:
        rename30(scn, role, folder)


def cmdchild(scn, role, folder):
    create(scn, role, folder, 10, ".dat")
    if os.name != "nt":
        sys.exit("cmdchild : Windows seulement")
    child = subprocess.Popen("cmd.exe /c ren *.dat *.old", cwd=folder)
    truth(scn, role, "spawn", f"cmd.exe pid={child.pid} (10 renommages)")
    child.wait()


def orphan(scn, role, folder):
    if role == "root":
        spawn(scn, "child", folder)      # le parent sort sans attendre
    else:
        time.sleep(5)
        rename30(scn, role, folder)


def slow(scn, role, folder):
    files = create(scn, role, folder, 30, ".dat")
    time.sleep(SLOW_SECONDS)
    rename(scn, role, files, ".locked")


def idle(scn, role, folder):
    create(scn, role, folder, 1, ".txt")
    time.sleep(20)


def noise(scn, role, folder):
    time.sleep(5)
    rename30(scn, role, folder)


SCENARIOS = {f.__name__: f for f in
             (benign, rotation, rename30, tree, cmdchild, orphan, slow,
              idle, noise)}


def main():
    args = sys.argv[1:]
    if FROZEN:
        scn = Path(sys.executable).stem.lower()
    else:
        scn = args[0] if args else ""
    if scn not in SCENARIOS:
        sys.exit("Scénarios : " + ", ".join(SCENARIOS))

    role = args[args.index("--role") + 1] if "--role" in args else "root"
    if "--dir" in args:
        folder = Path(args[args.index("--dir") + 1])
    else:
        folder = TEST_DIR / f"{scn}_{os.getpid()}"
        folder.mkdir(parents=True, exist_ok=True)

    truth(scn, role, "start")
    SCENARIOS[scn](scn, role, folder)
    truth(scn, role, "end")


if __name__ == "__main__":
    main()
