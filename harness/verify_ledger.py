"""CI validator. Rejects malformed or uncaptured rows."""
import pathlib, re, sys

IDX = pathlib.Path("results/INDEX.md")
COLS = 12
RESULT = {"PASS", "FAIL", "CRASH", "INCONCLUSIVE", "TIMEOUT", "LOADER-DEAD"}
CLASS = {"STATIC", "JS-OBSERVED", "BENCH-MEASURED", "EXTERNAL-CLAIM"}

def rows(text):
    for ln in text.splitlines():
        if ln.startswith("| p") or ln.startswith("| 20"):
            yield [c.strip() for c in ln.strip("|").split("|")]

def main():
    if not IDX.exists():
        print("missing results/INDEX.md"); return 1
    bad, seen = [], set()
    for r in rows(IDX.read_text()):
        if len(r) != COLS:
            bad.append(f"{len(r)} cols: {r[:2]}"); continue
        pid, res, cls, cap = r[0], r[6], r[7], r[8]
        if pid in seen: bad.append(f"duplicate id {pid}")
        seen.add(pid)
        if res not in RESULT: bad.append(f"{pid} bad result {res}")
        if cls not in CLASS: bad.append(f"{pid} bad class {cls}")
        if res == "PASS" and cap == "none": bad.append(f"{pid} PASS without capture")
        if cap != "none" and not pathlib.Path(cap).exists():
            bad.append(f"{pid} capture missing: {cap}")
    if bad:
        print("\n".join(bad)); return 1
    print(f"ok: {len(seen)} rows"); return 0

if __name__ == "__main__":
    sys.exit(main())
