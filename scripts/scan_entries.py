#!/usr/bin/env python3
"""Report .citrs payload entries (with byte offsets) for promotion.

Reads the package's ZIP central directory, streams each
payload/<platform>/ file through SHA-256, computes the data offset
(local header end) of every entry, and writes entries.json:

  [{platform, file, name, size, sha256, offset, length}, ...]

Exit non-zero on any structural problem (non-STORE entries, missing
payloads, oversize fields) so the workflow verdict fails closed.
"""
import hashlib
import json
import struct
import sys
import zipfile

PLATFORMS = {"macos", "windows", "linux"}


def data_offset(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> int:
    with open(zf.filename, "rb") as fh:
        fh.seek(info.header_offset)
        header = fh.read(30)
        if len(header) < 30 or header[:4] != b"PK\x03\x04":
            raise ValueError(f"bad local header for {info.filename}")
        name_len, extra_len = struct.unpack_from("<HH", header, 26)
    return info.header_offset + 30 + name_len + extra_len


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: scan_entries.py <pkg.citrs> <entries.json>", file=sys.stderr)
        return 2
    pkg, out_path = sys.argv[1], sys.argv[2]
    entries = []
    with zipfile.ZipFile(pkg) as zf:
        for info in zf.infolist():
            if info.filename.endswith("/"):
                continue
            parts = info.filename.split("/")
            isWeb = parts[0] == "web" and len(parts) >= 2
            if not isWeb and (len(parts) < 3 or parts[0] != "payload" or parts[1] not in PLATFORMS):
                continue
            if info.compress_type != zipfile.ZIP_STORED:
                print(f"entry {info.filename} is not STORE; refusing", file=sys.stderr)
                return 1
            # ZIP64 sizes come back as Python ints; the 20 GiB pool cap
            # is enforced store-side, entry size just must be positive.
            if info.file_size <= 0:
                print(f"entry {info.filename} has bad size {info.file_size}", file=sys.stderr)
                return 1
            h = hashlib.sha256()
            with zf.open(info) as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            entries.append({
                "platform": "web" if isWeb else parts[1],
                "file": info.filename,
                # Web entries keep the full archive path (serving key);
                # native entries keep the display basename.
                "name": info.filename if isWeb else parts[-1],
                "size": info.file_size,
                "sha256": h.hexdigest(),
                "offset": data_offset(zf, info),
                "length": info.compress_size,
            })
    if not entries:
        print("no payload entries found", file=sys.stderr)
        return 1
    with open(out_path, "w") as fh:
        json.dump(entries, fh, indent=2)
    print(f"wrote {len(entries)} entries to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
