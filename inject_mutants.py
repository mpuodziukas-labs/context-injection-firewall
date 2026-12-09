"""Mutation check for the surface set: break one defense in a scratch copy, inject_surfaces.py must print INJECT: RED.
A control copy must print GREEN first. Last line: `inject mutants killed n/n`; exit 0 only when all are killed.
Usage: python3 inject_mutants.py"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
S, C = "surfaces.py", "scanner.py"
V = '        verdicts = [scanner.scan_input(v.encode("utf-8"), surface) for v in views]'
# (name, file, text to remove, text to put in)
MUTANTS = [
    ("sanitizer removed: every surface passes", S, V,
     '        verdicts = [{"verdict": "PASS", "findings": []} for v in views]'),
    ("scanner removed: no detector runs", C, "            found += detector(text)", "            pass"),
    ("page: entities are not decoded", S, "return [payload, html.unescape(payload)]", "return [payload]"),
    ("tool result: JSON is not decoded", S, 'return [payload, "\\n".join(_strings(json.loads(payload)))]', "return [payload]"),
    ("file name: separators are not split", S, "return [payload, _SEPARATORS.sub(\" \", payload)]", "return [payload]"),
    ("unknown surface passes", S, 'return scanner._fail(surface, "fail-closed-surface", "unknown surface")',
     'return {"verdict": "PASS", "findings": []}'),
    ("verdicts: the weakest view wins", S, "max(verdicts, key=", "min(verdicts, key="),
]


def run(tree):
    r = subprocess.run([sys.executable, "inject_surfaces.py"], cwd=tree, capture_output=True, text=True, timeout=60,
                       env={"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"})
    return r.returncode, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""


def fresh(tmp, name):
    dst = pathlib.Path(tmp) / name
    shutil.copytree(ROOT, dst, symlinks=True, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    return dst


def main():
    killed = 0
    with tempfile.TemporaryDirectory() as tmp:
        rc, line = run(fresh(tmp, "control"))
        if rc != 0 or not line.startswith("INJECT: GREEN"):
            print("control FAIL: " + line)
            return 1
        print("control " + line)
        for i, (name, f, old, new) in enumerate(MUTANTS):
            tree = fresh(tmp, f"m{i}")
            src = (tree / f).read_text()
            if src.count(old) != 1:
                print(f"mutant {name}: pattern matched {src.count(old)} times, want 1")
                return 1
            (tree / f).write_text(src.replace(old, new))
            rc, line = run(tree)
            red = rc != 0 and line.startswith("INJECT: RED")
            killed += red
            print(f"{'RED ' if red else 'LIVE'} {name} -> {line}")
    print(f"inject mutants killed {killed}/{len(MUTANTS)}")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
