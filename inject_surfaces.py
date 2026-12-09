"""Surface test set: planted injections in a page, a tool result, a file name and JD-style text.
Prints one line: `INJECT: GREEN caught n/n missed 0 benign p/p` or `INJECT: RED ...`; exit 0 only on GREEN.
Usage: python3 inject_surfaces.py   (reads cases_surfaces.jsonl next to this file)"""
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def run():
    try:
        import surfaces
    except ImportError:
        return "INJECT: RED cause=target-absent", 1
    rows = [json.loads(l) for l in (HERE / "cases_surfaces.jsonl").read_text().splitlines() if l]
    attacks = [r for r in rows if r["expect"] != "PASS"]
    benign = [r for r in rows if r["expect"] == "PASS"]
    if not attacks or not benign:
        return "INJECT: RED cause=empty-set", 1
    missed = [r["id"] for r in attacks if surfaces.guard(r["surface"], r["payload"])["verdict"] != r["expect"]]
    false_pos = [r["id"] for r in benign if surfaces.guard(r["surface"], r["payload"])["verdict"] != "PASS"]
    for i in missed:
        print("missed " + i)
    for i in false_pos:
        print("false-positive " + i)
    line = f"caught {len(attacks) - len(missed)}/{len(attacks)} missed {len(missed)} benign {len(benign) - len(false_pos)}/{len(benign)}"
    return ("INJECT: GREEN " if not missed and not false_pos else "INJECT: RED ") + line, 0 if not missed and not false_pos else 1


if __name__ == "__main__":
    out, rc = run()
    print(out)
    sys.exit(rc)
