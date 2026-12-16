#!/usr/bin/env python3
"""Sofa Fluff Denial: Pairwise Image Judge entry.

The cartoon shows a golden retriever sitting proudly in the
wreckage of an exploded teal sofa cushion, one paw raised in
solemn denial, fluff on his nose and head, beside a sign that
asks "WHAT CUSHION?".

This program validates the bundled 1024x1024 artwork (PNG
signature, IHDR dimensions, chunk walk to IEND, 1 MiB gate)
and writes it to /output/entry.png for the judge.
"""

import hashlib
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "entry.png")
OUTPUT_DIR = "/output"
OUTPUT_NAME = "entry.png"
MAX_BYTES = 1024 * 1024
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def read_artwork(path):
    """Return the artwork bytes after checking the file exists."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"missing artwork: {path}")
    with open(path, "rb") as handle:
        return handle.read()


def check_gate(data):
    """Enforce the competition gate: whole PNG, 1024x1024, <= 1 MiB."""
    if len(data) > MAX_BYTES:
        raise ValueError(f"artwork is {len(data)} bytes, over the 1 MiB gate")
    if data[:8] != PNG_SIGNATURE:
        raise ValueError("artwork is not a PNG file")
    offset = 8
    width = height = None
    saw_iend = False
    while offset + 12 <= len(data):
        (length,) = struct.unpack(">I", data[offset : offset + 4])
        chunk_type = data[offset + 4 : offset + 8]
        chunk_data = data[offset + 8 : offset + 8 + length]
        (stored_crc,) = struct.unpack(
            ">I", data[offset + 8 + length : offset + 12 + length]
        )
        if zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF != stored_crc:
            raise ValueError(f"corrupt PNG chunk: {chunk_type!r}")
        if chunk_type == b"IHDR":
            width, height = struct.unpack(">II", chunk_data[:8])
        if chunk_type == b"IEND":
            saw_iend = True
            break
        offset += 12 + length
    if not saw_iend:
        raise ValueError("artwork PNG has no IEND chunk (truncated?)")
    if (width, height) != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
        raise ValueError(
            f"artwork is {width}x{height}, expected "
            f"{EXPECTED_WIDTH}x{EXPECTED_HEIGHT}"
        )
    return width, height


def write_output(data):
    """Write the validated bytes to /output/entry.png."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    destination = os.path.join(OUTPUT_DIR, OUTPUT_NAME)
    with open(destination, "wb") as handle:
        handle.write(data)
    return destination


def main(argv=None):
    try:
        data = read_artwork(SOURCE)
        width, height = check_gate(data)
    except (OSError, ValueError) as error:
        print(f"entry check failed: {error}", file=sys.stderr)
        return 1
    destination = write_output(data)
    digest = hashlib.sha256(data).hexdigest()[:16]
    print(
        f"wrote {destination} ({len(data)} bytes, {width}x{height}, "
        f"sha256:{digest}...)"
    )
    # The bundled copy and the written copy must match byte for byte.
    if not _same_bytes(SOURCE, destination):
        print("written entry differs from bundled artwork", file=sys.stderr)
        return 1
    return 0


def _same_bytes(first, second):
    with open(first, "rb") as a, open(second, "rb") as b:
        return a.read() == b.read()


if __name__ == "__main__":
    raise SystemExit(main())
