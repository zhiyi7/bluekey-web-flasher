#!/usr/bin/env python3
"""Copy runtime SteadKey web manager assets into dist/manage/."""

from pathlib import Path
import shutil
import sys

ALLOWED_SUFFIXES = {".html", ".css", ".js", ".mjs", ".png"}


def sync_manage(src_dir: Path, dst_dir: Path) -> list[str]:
    if not src_dir.is_dir():
        raise SystemExit(f"Source directory not found: {src_dir}")
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    copied: list[str] = []
    for entry in sorted(src_dir.iterdir()):
        if not entry.is_file():
            continue
        if entry.suffix not in ALLOWED_SUFFIXES:
            continue
        if ".test." in entry.name:
            continue
        shutil.copy2(entry, dst_dir / entry.name)
        copied.append(entry.name)
    for required in ("index.html", "app.js", "i18n.js", "byte-format.mjs"):
        if required not in copied:
            raise SystemExit(f"Missing required web manager file: {required}")
    return copied


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else root.parent / "steadkey" / "web"
    dst = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "dist" / "manage"
    files = sync_manage(src, dst)
    print(f"Synced {len(files)} runtime files to {dst}")
