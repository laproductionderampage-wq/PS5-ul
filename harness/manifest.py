"""Boot manifest. One row per boot, joined by boot_id from the ledger."""
import json, pathlib, time

MAN = pathlib.Path("results/BOOT_MANIFEST.md")

HEADER = "| boot_id | date | fw | slide | shape | probes | notes |\n|---|---|---|---|---|---|---|\n"

def ensure():
    MAN.parent.mkdir(exist_ok=True)
    if not MAN.exists():
        MAN.write_text(HEADER)

def add(boot_id, fw, slide="0x0", shape="host", probes="", notes=""):
    ensure()
    with MAN.open("a") as f:
        f.write(f"| {boot_id} | {time.strftime('%Y-%m-%d')} | {fw} | {slide} "
                f"| {shape} | {probes} | {notes} |\n")

if __name__ == "__main__":
    import sys
    add(*sys.argv[1:])
