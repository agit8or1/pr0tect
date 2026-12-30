#!/usr/bin/env python3
"""Reassemble and check the tracked Build 17 lab media without installing it."""
import argparse
import hashlib
from pathlib import Path
import tempfile

MEDIA = Path(__file__).resolve().parent
PARTS = {"pr0tect-os-17.iso": 21, "pr0tect-17.p0u": 13}
EXTRAS = ("pr0tect-17-Migration-Review.html", "pr0tect-17-management-tools.zip")


def assemble(media: Path, destination: Path) -> None:
    names = tuple(PARTS) + EXTRAS
    records = {}
    for line in (media / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split()
        if name not in names or name in records or len(digest) != 64:
            raise ValueError("Invalid media checksum manifest")
        int(digest, 16)
        records[name] = digest
    if set(records) != set(names):
        raise ValueError("Incomplete media checksum manifest")
    destination.mkdir(parents=True, exist_ok=True)
    for name in names:
        if (destination / name).exists() or (destination / name).is_symlink():
            raise FileExistsError(f"Refusing to replace {name}")
    with tempfile.TemporaryDirectory(prefix="pr0tect-17-", dir=destination) as stage:
        staged = Path(stage)
        for name in names:
            parts = [media / f"{name}.{i:02}" for i in range(PARTS[name])] if name in PARTS else [media / name]
            digest = hashlib.sha256()
            with (staged / name).open("wb") as out:
                for part in parts:
                    with part.open("rb") as src:
                        while block := src.read(1024 * 1024):
                            digest.update(block)
                            out.write(block)
            if digest.hexdigest() != records[name]:
                raise ValueError(f"Checksum failed for {name}")
        # All four files verified before making any visible. Hard links refuse
        # an existing destination, including one created after the initial check.
        for name in names:
            (destination / name).hardlink_to(staged / name)
            print(f"Verified {name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Directory for verified lab files")
    args = parser.parse_args()
    try:
        assemble(MEDIA, args.output)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Media assembly stopped: {exc}\n")


if __name__ == "__main__":
    main()
