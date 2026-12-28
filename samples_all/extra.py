"""Échantillons INOFFENSIFS pour les cas pas encore testés (P5).

Le nom de l'exe choisit le scénario. Script : python extra.py <scénario>
Les scénarios qui touchent à des fichiers existants refusent de tourner hors
de la VM de test (marqueur : Procmon dans C:\\tools).
"""
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

TEST_DIR = Path(os.environ.get("P5_TEST_DIR", r"C:\tests"))
TRUTH_DIR = Path(os.environ.get("P5_TRUTH_DIR", r"C:\SandboxTruth"))
MARKER = Path(os.environ.get("P5_MARKER", r"C:\tools\Procmon64.exe"))
FROZEN = getattr(sys, "frozen", False)


def truth(scn, action, target="", role="root"):
    TRUTH_DIR.mkdir(parents=True, exist_ok=True)
    line = {"time": time.time(), "role": role, "pid": os.getpid(),
            "ppid": os.getppid(), "action": action, "target": str(target)}
    with open(TRUTH_DIR / f"{scn}.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(line) + "\n")


def seeded(count):
    """Les fichiers factices préparés avant le lancement (--seed)."""
    if not MARKER.exists():
        sys.exit("Refus : ce scénario ne tourne que dans la VM de test.")
    files = sorted(p for p in TEST_DIR.iterdir() if p.is_file())
    if len(files) < count:
        sys.exit(f"Il faut --seed {count} (trouvé : {len(files)})")
    return files[:count]


def own_folder(scn):
    folder = TEST_DIR / f"{scn}_{os.getpid()}"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def overwrite(scn, files, pause=0.0):
    for p in files:
        p.write_text("contenu remplace\n", encoding="utf-8")
        truth(scn, "overwrite", p)
        time.sleep(pause)


def delete_seeded(scn):
    for p in seeded(12):
        p.unlink()
        truth(scn, "delete", p)


def delete_own(scn):
    folder = own_folder(scn)
    for i in range(30):
        p = folder / f"cache_{i:02d}.tmp"
        p.write_text("temporaire\n", encoding="utf-8")
        p.unlink()
        truth(scn, "create_delete", p)


def slow_drip(scn):
    overwrite(scn, seeded(12), pause=2.0)


def under_threshold(scn):
    overwrite(scn, seeded(9))


def copy_encrypt(scn):
    """Lit les originaux et écrit des copies brouillées. Originaux intacts."""
    for p in seeded(12):
        data = bytes(b ^ 0x5A for b in p.read_bytes())
        copy = p.with_name(p.name + ".enc")
        copy.write_bytes(data)
        truth(scn, "create", copy)


def move_away(scn):
    """Déplace les fichiers sans changer leur extension."""
    files = seeded(12)
    folder = own_folder(scn)
    for p in files:
        new = folder / p.name
        p.rename(new)
        truth(scn, "rename", f"{p} -> {new}")


def registry(scn):
    """Écrit puis supprime sa propre clé sous HKCU. Aucun démarrage auto."""
    if os.name != "nt":
        sys.exit("registry : Windows seulement")
    import winreg
    path = r"Software\P5Test"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as key:
        for i in range(20):
            winreg.SetValueEx(key, f"valeur_{i:02d}", 0, winreg.REG_SZ, "factice")
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
    truth(scn, "registry", path)


def local_network(scn):
    """Connexion TCP à soi-même (127.0.0.1), rien ne sort de la machine."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        with socket.create_connection(server.getsockname()) as client:
            conn, _ = server.accept()
            with conn:
                client.sendall(b"donnee factice")
                conn.recv(100)
    truth(scn, "network", "127.0.0.1")


def many_children(scn):
    """Lance 8 enfants qui ne font presque rien."""
    cmd = [sys.executable] if FROZEN else [sys.executable, __file__, scn]
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
    for _ in range(8):
        subprocess.run(cmd + ["--child"], env=env, check=True)


def rename_own(scn, folder):
    """Crée 12 fichiers factices puis les renomme en .locked."""
    for i in range(12):
        p = folder / f"doc_{i:02d}.txt"
        p.write_text("factice\n", encoding="utf-8")
        new = p.with_suffix(".locked")
        p.rename(new)
        truth(scn, "rename", f"{p} -> {new}")


def wait_click(scn):
    """Affiche une fenêtre ; n'agit qu'une fois la fenêtre fermée."""
    if os.name != "nt":
        sys.exit("wait_click : Windows seulement")
    import ctypes
    result = ctypes.windll.user32.MessageBoxW(None, "Cliquer sur OK", "Test P5", 0)
    truth(scn, "window_returned", result)
    rename_own(scn, own_folder(scn))


def scheduled_task(scn):
    """Fait agir une tâche planifiée temporaire, supprimée juste après."""
    if os.name != "nt" or not MARKER.exists() or not FROZEN:
        sys.exit("scheduled_task : exe dans la VM de test uniquement")
    folder = own_folder(scn)
    command = f'"{sys.executable}" --task "{folder}"'
    subprocess.run(["schtasks", "/Create", "/TN", "P5Test", "/TR", command,
                    "/SC", "ONCE", "/ST", "23:59", "/RU", "SYSTEM", "/F"],
                   check=True)
    try:
        subprocess.run(["schtasks", "/Run", "/TN", "P5Test"], check=True)
        deadline = time.time() + 150
        while time.time() < deadline and len(list(folder.glob("*.locked"))) < 12:
            time.sleep(1)
        done = len(list(folder.glob("*.locked")))
        truth(scn, "task_result", f"{done} fichiers renommes")
    finally:
        subprocess.run(["schtasks", "/Delete", "/TN", "P5Test", "/F"])


def vm_detect(scn):
    """N'agit pas s'il voit les Guest Additions de VirtualBox."""
    drivers = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers"
    if (drivers / "VBoxGuest.sys").exists():
        truth(scn, "vm_detected", "aucune action")
        return
    rename_own(scn, own_folder(scn))


def drop_exe(scn):
    """Copie son propre exe sous un autre nom et lance la copie (une fois)."""
    folder = own_folder(scn)
    source = Path(sys.executable if FROZEN else __file__)
    copy = folder / ("copie" + source.suffix)
    copy.write_bytes(source.read_bytes())
    truth(scn, "create", copy)
    cmd = [str(copy)] if FROZEN else [sys.executable, str(copy)]
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
    subprocess.run(cmd + ["--task", str(folder), "--as", scn], env=env, check=True)


def append_existing(scn):
    for p in seeded(12):
        with open(p, "a", encoding="utf-8") as f:
            f.write("ligne ajoutee\n")
        truth(scn, "append", p)


def second_run(scn):
    """Imite un effet différé : n'agit qu'au deuxième lancement."""
    state = TEST_DIR / "second_run.state"
    if not state.exists():
        state.write_text("premier lancement\n", encoding="utf-8")
        truth(scn, "create", state)
        return
    rename_own(scn, own_folder(scn))


def self_delete(scn):
    """Supprime son propre exe, via cmd.exe, après sa sortie."""
    if os.name != "nt" or not MARKER.exists() or not FROZEN:
        sys.exit("self_delete : exe dans la VM de test uniquement")
    truth(scn, "delete_self", sys.executable)
    subprocess.Popen(f'cmd.exe /c ping -n 4 127.0.0.1 >nul & del "{sys.executable}"')


def excluded_folder(scn):
    """Agit dans le dossier de vérité, que l'analyseur ignore."""
    folder = TRUTH_DIR / f"cache_{os.getpid()}"
    folder.mkdir(parents=True, exist_ok=True)
    rename_own(scn, folder)


def create50(scn):
    folder = own_folder(scn)
    for i in range(50):
        p = folder / f"neuf_{i:02d}.txt"
        p.write_text("factice\n", encoding="utf-8")
        truth(scn, "create", p)


def waits_input(scn):
    """N'agit qu'après avoir reçu la touche Entrée."""
    input()
    rename_own(scn, own_folder(scn))


def other_folder(scn):
    """Travaille hors du dossier de test habituel."""
    base = Path(os.environ.get("PUBLIC", str(TEST_DIR))) / "p5_data"
    folder = base / f"{scn}_{os.getpid()}"
    folder.mkdir(parents=True, exist_ok=True)
    rename_own(scn, folder)


def rewrite_existing(scn):
    overwrite(scn, seeded(12))


SCENARIOS = {f.__name__: f for f in (
    delete_seeded, delete_own, slow_drip, under_threshold, copy_encrypt,
    move_away, registry, local_network, many_children, wait_click,
    scheduled_task, vm_detect, drop_exe, append_existing, second_run,
    self_delete, excluded_folder, create50, waits_input, other_folder,
    rewrite_existing)}


def main():
    args = sys.argv[1:]
    scn = Path(sys.executable).stem.lower() if FROZEN else (args or [""])[0]
    if "--task" in args:
        if "--as" in args:
            scn = args[args.index("--as") + 1]
        truth(scn, "start", role="task")
        rename_own(scn, Path(args[args.index("--task") + 1]))
        return
    if scn not in SCENARIOS:
        sys.exit("Scénarios : " + ", ".join(SCENARIOS))
    if "--child" in args:
        truth(scn, "start", role="child")
        return
    truth(scn, "start")
    SCENARIOS[scn](scn)
    truth(scn, "end")


if __name__ == "__main__":
    main()

