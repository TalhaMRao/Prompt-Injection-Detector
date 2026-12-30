"""Download the public datasets at fixed commits into data/raw. Nothing here is copied into the repository."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
SOURCES = json.loads((ROOT / "training" / "sources.json").read_text(encoding="utf-8"))


def git(folder, *args):
    subprocess.run(["git", "-C", str(folder), *args], check=True)


def main(names):
    for name in names or SOURCES:
        source, folder = SOURCES[name], RAW / name
        if (folder / ".done").exists():
            continue
        folder.mkdir(parents=True, exist_ok=True)
        git(folder, "init", "-q")
        git(folder, "sparse-checkout", "set", *source["paths"])
        git(folder, "fetch", "-q", "--depth", "1", "--filter=blob:none", f"https://github.com/{source['repo']}", source["commit"])
        git(folder, "checkout", "-q", "FETCH_HEAD")
        (folder / ".done").touch()
        print(f"{name}: {source['repo']}@{source['commit'][:7]}")


if __name__ == "__main__":
    main(sys.argv[1:])
