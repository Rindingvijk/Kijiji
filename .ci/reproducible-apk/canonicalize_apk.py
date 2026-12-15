#!/usr/bin/env python3
"""Deterministic ZIP canonicalizer for unsigned FOSS Android APKs (GC5-09).

Rewrites a ZIP/APK archive using strictly Python 3 standard-library primitives:
  - Entries sorted lexicographically by UTF-8 filename
  - Timestamps normalized to UTC SOURCE_DATE_EPOCH (clamped >= 1980-01-01 00:00:00)
  - OS-specific extra fields and archive/entry comments stripped
  - UNIX create_system (3) and canonical external_attr (0o644 << 16) applied
  - Compression method preserved (ZIP_STORED for .so/resources.arsc, ZIP_DEFLATED level 9 otherwise)
"""

from __future__ import annotations

import argparse
import datetime
import os
import sys
import zipfile


MIN_ZIP_EPOCH = 315532800  # 1980-01-01T00:00:00Z (DOS ZIP timestamp floor)


def epoch_to_zip_datetime(source_date_epoch: int) -> tuple[int, int, int, int, int, int]:
    clamped = max(int(source_date_epoch), MIN_ZIP_EPOCH)
    dt = datetime.datetime.fromtimestamp(clamped, tz=datetime.timezone.utc)
    # DOS timestamps have 2-second granularity; round down to even seconds for full determinism.
    sec = dt.second - (dt.second % 2)
    return (dt.year, dt.month, dt.day, dt.hour, dt.minute, sec)


def canonicalize_apk(input_path: str, output_path: str, source_date_epoch: int) -> int:
    dt_tuple = epoch_to_zip_datetime(source_date_epoch)
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

    with zipfile.ZipFile(input_path, mode="r") as zin:
        entries = sorted(zin.infolist(), key=lambda info: info.filename)
        with zipfile.ZipFile(output_path, mode="w") as zout:
            zout.comment = b""
            for orig in entries:
                # Skip directory entries (APKs do not require empty directory records).
                if orig.is_dir():
                    continue
                payload = zin.read(orig.filename)
                comp_type = (
                    zipfile.ZIP_STORED
                    if orig.compress_type == zipfile.ZIP_STORED
                    else zipfile.ZIP_DEFLATED
                )
                zi = zipfile.ZipInfo(filename=orig.filename, date_time=dt_tuple)
                zi.compress_type = comp_type
                zi.create_system = 3  # UNIX
                zi.external_attr = 0o644 << 16
                zi.extra = b""
                zi.comment = b""
                if comp_type == zipfile.ZIP_DEFLATED:
                    zout.writestr(zi, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
                else:
                    zout.writestr(zi, payload, compress_type=zipfile.ZIP_STORED)
    return len(entries)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministically canonicalize an unsigned Android APK archive."
    )
    parser.add_argument("--input", required=True, help="Path to source unsigned APK")
    parser.add_argument("--output", required=True, help="Path to write canonicalized APK")
    parser.add_argument(
        "--source-date-epoch",
        required=True,
        type=int,
        help="UTC Unix timestamp (SOURCE_DATE_EPOCH) for all ZIP entries",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    count = canonicalize_apk(args.input, args.output, args.source_date_epoch)
    print(f"CANONICALIZED {args.output} ({count} entries, SOURCE_DATE_EPOCH={args.source_date_epoch})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
