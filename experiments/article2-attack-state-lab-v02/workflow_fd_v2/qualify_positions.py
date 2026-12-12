"""Small qualification on public temporary files, with no collection services."""
import json
import os
from pathlib import Path
import tempfile
import time

from positions import Reading, fdinfo


def qualify():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        directory = root / "directory"
        directory.mkdir()
        for i in range(8):
            (directory / str(i)).write_text(str(i))
        file = root / "blocks"
        file.write_bytes(bytes(range(128))*16)
        read_position = lambda fd: fdinfo(os.getpid(), fd)[0]
        result = {}
        for name, path in (("directory", directory), ("file", file)):
            held = os.open(path, os.O_RDONLY)
            try:
                start = read_position(held)
                os.fstat(held)
                metadata = read_position(held)
                if name == "directory":
                    if len(os.listdir(held)) != 8:
                        raise ValueError("unexpected listdir")
                    result["listdir_position_after_return"] = read_position(held)
                with Reading(path, name == "directory") as transient:
                    transient.page()
                    other = read_position(transient.fd)
                after_other = read_position(held)
                with Reading(path, name == "directory") as sequence:
                    pages = [read_position(sequence.fd)]
                    for _ in range(3):
                        sequence.page()
                        pages.append(read_position(sequence.fd))
                    post = read_position(sequence.fd)
                result[name] = dict(start=start, after_fstat=metadata, transient_after_page=other,
                    held_after_transient=after_other, sequence_positions=pages,
                    retained_after_third_page=post)
            finally:
                os.close(held)
        return dict(unix_ns=time.time_ns(), boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    observations=result)


if __name__ == "__main__":
    print(json.dumps(qualify()))
