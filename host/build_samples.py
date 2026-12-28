"""
build_samples.py - runs on the HOST PC. Turns every samples/*.py into samples/dist/<name>.exe
with PyInstaller (the exe carries its own Python, like the professor's samples).

Usage:  python build_samples.py            (builds all)
        python build_samples.py locker30   (builds one)
"""
import glob
import os
import subprocess
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
SAMPLES = os.path.join(ROOT, "samples")
DIST = os.path.join(SAMPLES, "dist")
WORK = os.path.join(ROOT, "build", "samples")


def build(script):
    name = os.path.splitext(os.path.basename(script))[0]
    result = subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--onefile", "--noconfirm", "--log-level", "ERROR",
         "--distpath", DIST, "--workpath", WORK, "--specpath", WORK, script],
        capture_output=True, text=True)
    exe = os.path.join(DIST, name + ".exe")
    ok = result.returncode == 0 and os.path.isfile(exe)
    print("%-18s %s" % (name, ("OK  %d bytes" % os.path.getsize(exe)) if ok else "FAILED"))
    if not ok:
        print(result.stderr[-500:])
    return ok


def main():
    wanted = set(sys.argv[1:])
    scripts = sorted(glob.glob(os.path.join(SAMPLES, "*.py")))
    results = [build(s) for s in scripts if not wanted or os.path.splitext(os.path.basename(s))[0] in wanted]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
