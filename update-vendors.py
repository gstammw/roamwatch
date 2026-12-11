#!/usr/bin/env python3
"""Build a local vendor index from the IEEE assignment registers."""
import argparse
import csv
import gzip
import io
import json
import re
import tempfile
import urllib.request
from pathlib import Path

REGISTRIES = {
    6: "https://standards-oui.ieee.org/oui/oui.csv",
    7: "https://standards-oui.ieee.org/oui28/mam.csv",
    9: "https://standards-oui.ieee.org/oui36/oui36.csv",
}
MAX_BYTES = 16 * 1024 * 1024


def assignments(data, length):
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
    if not {"Assignment", "Organization Name"} <= set(reader.fieldnames or ()):
        raise ValueError("The IEEE CSV is missing assignment columns")
    entries = {}
    for row in reader:
        prefix = (row["Assignment"] or "").strip().upper()
        vendor = (row["Organization Name"] or "").strip()
        if vendor and re.fullmatch(r"[0-9A-F]{%d}" % length, prefix):
            entries[prefix] = vendor
    if not entries:
        raise ValueError("The IEEE CSV contains no valid assignments")
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("config") / "ieee-vendors.json.gz")
    parser.add_argument("--csv-dir", type=Path, help="Directory holding oui.csv, mam.csv and oui36.csv")
    args = parser.parse_args()

    entries = {}
    for length, url in REGISTRIES.items():
        try:
            if args.csv_dir:
                stream = (args.csv_dir / url.rsplit("/", 1)[-1]).open("rb")
            else:
                stream = urllib.request.urlopen(url, timeout=30)
            with stream:
                data = stream.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("IEEE CSV exceeds the size limit")
            entries.update(assignments(data, length))
        except (OSError, ValueError) as error:
            parser.error(f"{url}: {error}. Use --csv-dir with local copies if downloading fails.")

    output = args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as stream:
            temporary = Path(stream.name)
            with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as compressed:
                compressed.write(json.dumps(entries, sort_keys=True, ensure_ascii=False).encode("utf-8"))
        temporary.chmod(0o644)
        temporary.replace(output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(f"Wrote {len(entries)} vendor assignments to {output}")


if __name__ == "__main__":
    main()
