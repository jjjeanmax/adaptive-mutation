"""Reproduce the DEDALE benign task linkage and the Windows Class 1 denominator."""

import argparse
import bz2
import io
import json
import re
import struct
import zlib
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path, PureWindowsPath
from urllib.request import Request, urlopen
from zipfile import ZipFile


BEHAVIOUR_HASH = "d93eb8ffb70f446f35eeb09678e95b40b10478aa51ab7516e1902df7b5b791e8"
LABELS_HASH = "729ac223a89c70f771861920b6b9ee3ab1bb5569e12ec54c04f380aadf574dc7"
HOUR_HASH = "413f278e1d42d65d5a4cf0a3d031d756fa9384cf2ec0d012c38c1ac0ca63eeda"
HOUR = "2025-01-12 10"
MEMBER = "daily_winlogbeat/D21_H10_2025-01-12T10_winlogbeat_F491.jsonl.bz2"
LABEL_MEMBER = "system_labels/clients_1_and_2/malicious_events_class_1.jsonl"


def verified(data, expected):
    if sha256(data).hexdigest() != expected:
        raise ValueError("Source differs from the pinned DEDALE release")
    return data


def read_range(start, size):
    url = f"https://entrepot.recherche.data.gouv.fr/api/access/datafile/717892?n={start}"
    stop = start + size - 1
    request = Request(url, headers={"Range": f"bytes={start}-{stop}", "Accept-Encoding": "identity"})
    with urlopen(request, timeout=30) as response:
        content_range = f"bytes {start}-{stop}/27123250952"
        if response.status != 206 or response.headers.get("Content-Range") != content_range:
            raise ValueError("Server did not return the requested interval")
        data = response.read(size + 1)
        if len(data) != size:
            raise ValueError("Incomplete interval")
        return data


def fetch_hour():
    # ZIP directory of this specific published container. No request for the entire archive.
    offset = 3287629745
    header = read_range(offset, 30)
    if header[:4] != b"PK\x03\x04" or struct.unpack_from("<H", header, 8)[0] != 8:
        raise ValueError("Unexpected ZIP local header")
    name_size, extra_size = struct.unpack_from("<HH", header, 26)
    body = read_range(offset + 30 + name_size + extra_size, 1257320)
    return zlib.decompress(body, -15)


def task_rows(archive):
    for member in archive.namelist():
        host_match = re.search(r"_internal_company_client_windows_(\d+)_ub\.log$", member)
        if not host_match:
            continue
        hostname = "client" + host_match.group(1)
        with archive.open(member) as records:
            for record in records:
                if not record.startswith(HOUR.encode("ascii")):
                    continue
                fields = record.decode("utf-8").strip().split(" - ", 4)
                if len(fields) != 5 or fields[3] != "generate_txt_file":
                    continue
                match = re.fullmatch(r"create_txt_file: ([a-z]:\\.*?\.txt)", fields[4], re.I)
                if match is None:
                    raise ValueError("Unexpected task format in the selected hour")
                key = (hostname, PureWindowsPath(match.group(1)))
                yield key, datetime.fromisoformat(fields[0].replace(",", "."))


def is_filecreate(record):
    event = record.get("event", {})
    return event.get("provider") == "Microsoft-Windows-Sysmon" and str(event.get("code")) == "11"


def compare(tasks, compressed_hour):
    counts = Counter(key for key, _ in tasks)
    times = defaultdict(list)
    event_count = 0
    with bz2.open(io.BytesIO(compressed_hour), "rb") as records:
        for line in records:
            record = json.loads(line)
            if not is_filecreate(record):
                continue
            event_count += 1
            hostname = record["host"]["name"].partition(".")[0].casefold()
            key = (hostname, PureWindowsPath(record["file"]["path"]))
            if key in counts:
                stamp = datetime.fromisoformat(record["@timestamp"].replace("Z", "+00:00"))
                times[key].append(stamp.astimezone(timezone.utc).replace(tzinfo=None))
    offsets = []
    for key, task_time in tasks:
        if counts[key] == 1 and len(times[key]) == 1:
            difference = times[key][0] - task_time
            offsets.append(difference // datetime.resolution)
    return {
        "benign_tasks": len(tasks),
        "benign_workstations": len({key[0] for key, _ in tasks}),
        "filecreate_events_in_hour": event_count,
        "one_to_one_matches": len(offsets),
        "sysmon_minus_task_on_published_clocks_us_sorted": sorted(offsets),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--behaviour", required=True, type=Path)
    parser.add_argument("--labels", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--hour", type=Path, help=f"Extracted member {MEMBER}")
    source.add_argument("--fetch-hour", action="store_true", help="Read two pinned HTTP byte ranges")
    options = parser.parse_args()
    with ZipFile(io.BytesIO(verified(options.behaviour.read_bytes(), BEHAVIOUR_HASH))) as archive:
        tasks = list(task_rows(archive))
    compressed = fetch_hour() if options.fetch_hour else options.hour.read_bytes()
    result = compare(tasks, verified(compressed, HOUR_HASH))
    with ZipFile(io.BytesIO(verified(options.labels.read_bytes(), LABELS_HASH))) as archive:
        with archive.open(LABEL_MEMBER) as records:
            total = creates = 0
            for line in records:
                total += 1
                creates += is_filecreate(json.loads(line))
    result.update(windows_class1_records=total, windows_class1_filecreate=creates)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
