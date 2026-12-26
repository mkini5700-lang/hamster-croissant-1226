# One Hamster, One Croissant, No Surrender — make.fun entry.
#
# Writes one wordless picture: the dramatic rescue mission of a tiny
# hamster stealing a giant croissant. In a flowing red scarf, both feet
# braced on a cozy kitchen counter and cheeks puffed with effort, the
# hamster hauls an enormous croissant off its board by a rope, crumbs
# scattering where the pastry scrapes across the wood. A teacup nearly
# as tall as the hero stands behind them. No speech, no captions, no
# lettering anywhere in the image — the strain carries the joke.
#
# The artwork is this entry's own picture, shipped beside this file as
# croissant-rescue.png (1024x1024 PNG, shipped as a real file).
# Before writing, the program checks the bounty gate itself — a whole
# PNG, square, at most 1024x1024 and 1 MiB, matching the recorded
# sha256 — walking the PNG chunks and verifying each CRC with the
# standard library only, so the check holds offline and without PIL.
# The image is then written directly to the output path, chmodded
# 0644, and the bytes on disk are re-hashed afterwards, so a torn or
# swapped copy can never pass silently.
#
# Run it:  MAKEFUN_OUTPUT_DIR=out python3 main.py   (writes out/entry.png)
#          ENTRY_OUTPUT=pic.png python3 main.py     (writes pic.png)
# With neither set, it writes /output/entry.png.

import binascii
import hashlib
import os
import struct
import sys
from pathlib import Path

IMAGE_FILE = Path(__file__).resolve().parent / "croissant-rescue.png"
IMAGE_SHA256 = "f7e0aac203117123b7eecfaa838ea3c0c0be6a4fd87741f410f21fad446d38d1"

MAX_BYTES = 1_048_576  # 1 MiB gate
MAX_SIDE = 1024        # 1024x1024 gate
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def png_dimensions(raw: bytes) -> tuple[int, int]:
    """Validate a whole PNG and return its (width, height).

    Walks every chunk after the 8-byte signature: each chunk is a
    4-byte big-endian length, a 4-byte type, that many data bytes, and
    a CRC32 over type+data. The first chunk must be IHDR (width and
    height are its first two big-endian uint32s) and the walk must end
    exactly at an IEND chunk with nothing trailing. Anything else is
    not a whole PNG this entry can ship.
    """
    if raw[:8] != PNG_SIGNATURE:
        raise ValueError("missing PNG signature")
    offset = len(PNG_SIGNATURE)
    width = height = 0
    seen_ihdr = False
    while offset < len(raw):
        if offset + 8 > len(raw):
            raise ValueError("truncated chunk header")
        (length,) = struct.unpack(">I", raw[offset:offset + 4])
        chunk_type = raw[offset + 4:offset + 8]
        data_start = offset + 8
        data_end = data_start + length
        if data_end + 4 > len(raw):
            raise ValueError(f"truncated {chunk_type!r} chunk")
        (stored_crc,) = struct.unpack(">I", raw[data_end:data_end + 4])
        actual_crc = binascii.crc32(raw[offset + 4:data_end]) & 0xFFFFFFFF
        if actual_crc != stored_crc:
            raise ValueError(f"CRC mismatch in {chunk_type!r} chunk")
        if not seen_ihdr:
            if chunk_type != b"IHDR" or length < 8:
                raise ValueError("first chunk is not IHDR")
            width, height = struct.unpack(
                ">II", raw[data_start:data_start + 8])
            if width == 0 or height == 0:
                raise ValueError(f"implausible dimensions {width}x{height}")
            seen_ihdr = True
        offset = data_end + 4
        if chunk_type == b"IEND":
            if offset != len(raw):
                raise ValueError("trailing bytes after IEND")
            return width, height
    raise ValueError("missing IEND chunk (truncated PNG?)")


def check_gate(raw: bytes) -> tuple[int, int]:
    """Refuse to write anything that would fail the bounty gate."""
    if len(raw) > MAX_BYTES:
        raise SystemExit(
            f"croissant-rescue.png is {len(raw)} bytes, over the 1 MiB gate")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != IMAGE_SHA256:
        raise SystemExit(
            f"croissant-rescue.png sha256 {digest} != recorded {IMAGE_SHA256}")
    try:
        width, height = png_dimensions(raw)
    except ValueError as exc:
        raise SystemExit(f"croissant-rescue.png is not a whole PNG: {exc}") from exc
    if width != height:
        raise SystemExit(f"image is {width}x{height}, not square")
    if width > MAX_SIDE or height > MAX_SIDE:
        raise SystemExit(f"image is {width}x{height}, over the 1024x1024 gate")
    return width, height


def resolve_output_path() -> Path:
    """ENTRY_OUTPUT (a file) wins, then MAKEFUN_OUTPUT_DIR / OUTPUT_DIR, then /output."""
    entry_output = os.environ.get("ENTRY_OUTPUT", "").strip()
    if entry_output:
        return Path(entry_output)
    out_dir = (os.environ.get("MAKEFUN_OUTPUT_DIR", "").strip()
               or os.environ.get("OUTPUT_DIR", "").strip() or "/output")
    return Path(out_dir) / "entry.png"


def write_image_entry(raw: bytes) -> Path:
    """Write the entry image directly, then prove the disk bytes match."""
    out_path = resolve_output_path()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        out_path.write_bytes(raw)
        os.chmod(out_path, 0o644)
    except OSError as exc:
        raise SystemExit(f"could not write {out_path}: {exc}") from exc
    if hashlib.sha256(out_path.read_bytes()).hexdigest() != IMAGE_SHA256:
        raise SystemExit(f"{out_path} on disk does not match croissant-rescue.png")
    return out_path


def main() -> int:
    try:
        raw = IMAGE_FILE.read_bytes()
    except OSError as exc:
        print(f"error: cannot read shipped artwork {IMAGE_FILE}: {exc}",
              file=sys.stderr)
        return 1
    width, height = check_gate(raw)
    entry_path = write_image_entry(raw)
    print(f"wrote {entry_path} ({len(raw)} bytes, {width}x{height}, "
          f"mode 0644, sha256 {IMAGE_SHA256})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
