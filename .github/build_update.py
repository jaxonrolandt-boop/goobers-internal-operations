"""Build the update zip for one commit, the way the updater expects it.

    python .github/build_update.py --out dist [--commit HEAD] [--tag v1.7.0]

Run by .github/workflows/release.yml when a version tag is pushed, and fine
to run by hand. It writes into --out:

    goobers-update-v<version>-<date>-<time>.zip   the update itself
    release-notes.md                              this version's CHANGELOG entry

What goes in the zip is every file in that commit that update.py will accept,
read from git rather than from the folder, so nothing that is lying about
uncommitted -- .env, config.json, data -- can ever end up in it. Files the
updater would refuse (this folder, for one) are left out, since a single one
would make it refuse the whole zip. Alongside them goes update-manifest.json:
the version, when it was built, the repository later updates come from, and
every file the zip holds, which is how a later update knows what it may
remove.

It refuses to build when the version in core/version.py has no entry at the
top of CHANGELOG.md, or does not match --tag, and checks the finished zip
with update.py's own reader before it is called done.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import update  # noqa: E402 - the updater's own rules decide what may ship

NAME = "goobers-internal-operations"
REPOSITORY = "jaxonrolandt-boop/goobers-internal-operations"
# Build times are written on this clock, the one every release so far has
# used. Only their order matters: the updater installs the newest build.
CLOCK = dt.timezone(dt.timedelta(hours=-6))
# Top-level files first, as the earlier releases had them. Only tidiness.
FIRST = ("bot.py", "manage.py", "tray.py", "window.py", "smoke_test.py", "update.py")


def git(*args: str, binary: bool = False):
    out = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=True)
    return out.stdout if binary else out.stdout.decode("utf-8")


def fail(text: str) -> None:
    print(f"error: {text}", file=sys.stderr)
    raise SystemExit(1)


def changelog_entry(text: str) -> str:
    """The newest entry of CHANGELOG.md: everything above the first ---."""
    return text.split("\n---\n", 1)[0].rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, type=Path, help="folder to write into")
    parser.add_argument("--commit", default="HEAD", help="what to build (default HEAD)")
    parser.add_argument("--tag", default="", help="the tag being released, which must match the version")
    args = parser.parse_args()

    commit = git("rev-parse", "--verify", f"{args.commit}^{{commit}}").strip()
    version_file = git("show", f"{commit}:core/version.py")
    found = re.search(r'^VERSION = "(\d+\.\d+\.\d+)"$', version_file, re.M)
    if not found:
        fail("core/version.py has no VERSION = \"X.Y.Z\" line")
    version = found.group(1)
    if args.tag and args.tag != f"v{version}":
        fail(f"the tag is {args.tag} but core/version.py says {version}; they must agree")
    changelog = git("show", f"{commit}:CHANGELOG.md")
    first = changelog.splitlines()[0] if changelog else ""
    if not re.match(rf"^# Update Log - v{re.escape(version)}\b", first):
        fail(f"CHANGELOG.md does not start with an entry for v{version}; it starts: {first!r}")

    tracked = git("ls-tree", "-r", "--name-only", commit).split("\n")
    tracked = [name for name in tracked if name]
    files = [name for name in tracked if update.entry_problem(name) is None and name != update.MANIFEST]
    skipped = sorted(set(tracked) - set(files))
    missing = [name for name in update.REQUIRED if name not in files]
    if missing:
        fail("the commit lacks files every update must carry: " + ", ".join(missing))
    files.sort(key=lambda n: (n not in FIRST, FIRST.index(n) if n in FIRST else 0, "/" in n, n))

    now = dt.datetime.now(CLOCK)
    manifest = {
        "name": NAME,
        "release": version,
        "built": now.strftime("%Y-%m-%dT%H:%M:%S"),
        "repository": REPOSITORY,
        "files": sorted(files + [update.MANIFEST]),
    }
    args.out.mkdir(parents=True, exist_ok=True)
    target = args.out / f"goobers-update-v{version}-{now.strftime('%Y-%m-%d-%H%M')}.zip"
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in files:
            archive.writestr(name, git("show", f"{commit}:{name}", binary=True))
        archive.writestr(update.MANIFEST, json.dumps(manifest, indent=2))

    # The same check the bot's PC makes before installing anything.
    try:
        bundle = update.read_bundle(target)
    except update.Refused as exc:
        target.unlink(missing_ok=True)
        fail(f"the updater would refuse this zip: {exc}")
    if bundle.release != version or not update.ASSET_NAME.match(target.name):
        target.unlink(missing_ok=True)
        fail("the zip does not read back as what was built")

    (args.out / "release-notes.md").write_text(changelog_entry(changelog), encoding="utf-8")
    print(f"built {target.name}: v{version} from {commit[:7]}, {len(files)} files")
    if skipped:
        print("left out, as no update may carry them: " + ", ".join(skipped))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
