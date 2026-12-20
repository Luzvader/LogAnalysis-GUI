"""Rebuild synthetic test fixtures with Python 3 and the 7-Zip CLI."""
import datetime as dt
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

ROOT = Path(__file__).parent
NAMES = ("z-last/z.csv", "base/first.csv", "mid/overlap.csv")


def source(member):
    zone = dt.timezone(dt.timedelta(hours=(5, 0, -4)[member]))
    start = dt.datetime(2025, 6, 20, tzinfo=dt.timezone.utc)
    rows = ["timestamp,srcip,action,message"]
    for row in range(71):
        progression = (row * 31 + member * 2) % 70
        moment = start + dt.timedelta(days=progression % 4, minutes=(progression * 13) % 45)
        nanos = (1, 150000001, 150000000, 900000000)[(row + member) % 4]
        if row in (0, 1):
            moment, nanos = start + dt.timedelta(seconds=10), (100000001, 100000000)[row]
        local = moment.astimezone(zone)
        offset = local.strftime("%z")
        stamp = local.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09}" + offset[:3] + ":" + offset[3:]
        if row in (7, 45, 70):
            stamp = ""
        action = "deny" if (row + member) % 3 == 0 else "accept"
        rows.append(f"{stamp},192.0.2.{row + 1},{action},synthetic-{member}-{row:02}")
    return ("\n".join(rows) + "\n").encode()


def rar4_header(kind, flags, body=b""):
    header = struct.pack("<BHH", kind, flags, len(body) + 7) + body
    return struct.pack("<H", zlib.crc32(header) & 0xFFFF) + header


def vint(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def rar5_header(body):
    packet = vint(len(body)) + body
    return struct.pack("<I", zlib.crc32(packet)) + packet


def main(sevenzip):
    rar4 = bytearray(b"Rar!\x1a\x07\x00" + rar4_header(0x73, 0, bytes(6)))
    rar5 = bytearray(b"Rar!\x1a\x07\x01\x00" + rar5_header(b"\x01\x00\x00"))
    with tempfile.TemporaryDirectory() as work, zipfile.ZipFile(ROOT / "overlap.zip", "w", zipfile.ZIP_DEFLATED) as zip_out:
        for index, name in enumerate(NAMES):
            data, filename = source(index), name.encode()
            path = Path(work) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            zip_entry = zipfile.ZipInfo(name)
            zip_out.writestr(zip_entry, data, compress_type=zipfile.ZIP_DEFLATED)
            rar4_fields = struct.pack("<IIBIIBBHI", len(data), len(data), 3, zlib.crc32(data),
                                      0x58210000, 20, 0x30, len(filename), 0o100644)
            rar4 += rar4_header(0x74, 0x8000, rar4_fields + filename) + data
            rar5_fields = b"".join(vint(v) for v in (2, 2, len(data), 4, len(data), 0o100644))
            rar5_fields += struct.pack("<I", zlib.crc32(data))
            rar5_fields += b"".join(vint(v) for v in (0, 1, len(filename))) + filename
            rar5 += rar5_header(rar5_fields) + data
        out = ROOT / "overlap.7z"
        out.unlink(missing_ok=True)
        subprocess.run(
            [sevenzip, "a", "-t7z", "-ms=on", "-mx=5", "-mtc=off", "-mta=off", "-mtm=off", str(out), *NAMES],
            cwd=work, check=True,
        )
    (ROOT / "overlap-rar4.rar").write_bytes(rar4 + rar4_header(0x7B, 0x4000))
    (ROOT / "overlap-rar5.rar").write_bytes(rar5 + rar5_header(b"\x05\x00\x00"))
    for name in ("overlap.zip", "overlap.7z", "overlap-rar4.rar", "overlap-rar5.rar"):
        subprocess.run([sevenzip, "t", str(ROOT / name)], check=True)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "7z")
