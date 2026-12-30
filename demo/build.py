"""Collect the demo page, the guard and the results into one folder that GitHub Pages can serve.

Python in the browser (Pyodide) and the font come from npm at fixed versions and are served from the site itself.
"""
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from evaluation.report import ATTACKS, NAMES, SAFE, pct, read  # noqa: E402

SITE = ROOT / "site"
PYODIDE, FONT = "pyodide@314.0.8", "@fontsource/atkinson-hyperlegible@6.0.1"


def npm_files(package, wanted, target):
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["npm", "pack", "--silent", package], cwd=folder, check=True, stdout=subprocess.DEVNULL)
        with tarfile.open(next(Path(folder).glob("*.tgz"))) as archive:
            for source, name in wanted.items():
                (target / name).write_bytes(archive.extractfile(f"package/{source}").read())


def main():
    shutil.rmtree(SITE, ignore_errors=True)
    SITE.mkdir()
    for name in ("index.html", "bridge.py"):
        shutil.copy(ROOT / "demo" / name, SITE)

    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((ROOT / "promptguard").rglob("*")):
            if path.suffix in (".py", ".gz") and path.name not in ("server.py", "transformer.py"):
                archive.write(path, path.relative_to(ROOT))
    (SITE / "promptguard.zip").write_bytes(package.getvalue())

    core = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json")
    npm_files(PYODIDE, {n: n for n in core}, SITE / "pyodide")
    npm_files(FONT, {f"files/atkinson-hyperlegible-latin-{w}-normal.woff2": n for w, n in ((400, "regular.woff2"), (700, "bold.woff2"))}, SITE / "fonts")

    sets, reworded, replay = read("benchmark")["full"]["sets"], read("evasion")["reworded"], read("agent_replay")["by_attack"]["all"]
    line = lambda n: [NAMES[n], f"{sets[n]['n']:,}", pct(sets[n]["flagged"], sets[n]["n"])]
    groups = [
        ["Attacks (higher is better)", [["Recorded AI agent hijacks, caught when read or when acting (AgentDojo)", f"{replay['hijacked_runs']:,}",
                                         pct(replay["caught_by_either"], replay["hijacked_runs"])]] + [line(n) for n in ATTACKS if not n.startswith("holdout")]],
        ["Safe text (lower is better)", [line(n) for n in SAFE if not n.startswith("holdout")]],
    ]
    (SITE / "summary.json").write_text(json.dumps({"groups": groups, "reworded": pct(reworded["through_within_101"], reworded["attacks"])}), encoding="utf-8")
    print(f"site is {sum(f.stat().st_size for f in SITE.rglob('*') if f.is_file()) / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
