#!/usr/bin/env python3
"""Refresh the vendored SigmaHQ rule pack in ``rules/sigma/sigmahq``.

Copies every SigmaHQ rule that Greywatch can evaluate (it loads without being
skipped) at or above a minimum level, preserving SigmaHQ's directory layout,
and records the source commit plus the Detection Rule License attribution.

    python3 scripts/sigma_sync.py                      # clone SigmaHQ (needs git + network)
    python3 scripts/sigma_sync.py --source ~/src/sigma  # use an existing checkout

Rules are copied byte-for-byte: author, references and license metadata stay
intact, as DRL 1.1 requires.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from backend.app.sigma import SigmaError, compile_rule  # noqa: E402

SIGMAHQ_URL = "https://github.com/SigmaHQ/sigma.git"
SOURCE_DIRS = ("rules/linux", "rules/network", "rules-emerging-threats")
LEVELS = ("informational", "low", "medium", "high", "critical")


def _git(args: list[str], cwd: Path) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


def _clone(target: Path) -> Path:
    subprocess.run(
        ["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse", SIGMAHQ_URL, str(target)],
        check=True,
    )
    _git(["sparse-checkout", "set", *SOURCE_DIRS], target)
    return target


def sync(source: Path, dest: Path, min_level: str) -> tuple[int, int]:
    import yaml

    threshold = LEVELS.index(min_level)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    copied = considered = 0
    for subdir in SOURCE_DIRS:
        base = source / subdir
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.yml")):
            considered += 1
            try:
                document = yaml.safe_load(path.read_text(encoding="utf-8"))
                rule = compile_rule(document, path)
            except (SigmaError, yaml.YAMLError, UnicodeDecodeError):
                continue
            if LEVELS.index(rule.level) < threshold:
                continue
            target = dest / path.relative_to(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
            copied += 1
    return copied, considered


def write_readme(dest: Path, commit: str, commit_date: str, copied: int, considered: int, min_level: str) -> None:
    (dest / "README.md").write_text(
        f"""# SigmaHQ rules (vendored)

These {copied} rules come from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)
at commit `{commit}` ({commit_date}). They are the rules, out of {considered}
considered in `{"`, `".join(SOURCE_DIRS)}`, that Greywatch can evaluate with the
telemetry it collects, at level `{min_level}` or above.

Refreshed {date.today().isoformat()} with `python3 scripts/sigma_sync.py`.

## License

Released under the [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License).
Each file is unmodified and keeps its original `author` and `references`,
which is the attribution the license requires. To drop a rule, delete its
file; to stop loading the pack, remove this directory or point
`GREYWATCH_SIGMA_RULES_DIR` elsewhere.
""",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", type=Path, help="existing SigmaHQ checkout (default: clone)")
    parser.add_argument("--dest", type=Path, default=REPO_ROOT / "rules" / "sigma" / "sigmahq")
    parser.add_argument("--min-level", choices=LEVELS, default="medium")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as scratch:
        source = args.source or _clone(Path(scratch) / "sigma")
        commit = _git(["rev-parse", "HEAD"], source)
        commit_date = _git(["log", "-1", "--format=%cs"], source)
        copied, considered = sync(source, args.dest, args.min_level)
        write_readme(args.dest, commit, commit_date, copied, considered, args.min_level)
    print(f"Vendored {copied} of {considered} SigmaHQ rules into {args.dest} (commit {commit[:12]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
