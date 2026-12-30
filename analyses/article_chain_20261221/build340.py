"""Only extend pinned 265 and 327 with independent state copies on G:."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build334c as builder

OUT = Path("G:/dissertation/Lab02/series340")
ORIGINAL = {
    "dense": ("dense", builder.PIN),
    "fused": ("intake_fused", "9ab760f4b42bf94b6d47077877186695c1c2afe42cd308667d6c11a6296de3d3")
}


def variant(kind):
    name, pin = ORIGINAL[kind]
    src = (builder.LAB/f"phase_request_{name}.pyx").read_text(encoding="utf-8")
    if sha256(src.encode()).hexdigest() != pin:
        raise ValueError("unverified source")
    extension = (builder.LAB/f"phase_request_fork_{kind}.pxi").read_text(encoding="utf-8")
    return src.rstrip()+"\n\n"+extension


def main(path):
    if path.drive.upper() != "G:":
        raise ValueError("data volume")
    path.mkdir(exist_ok=True)
    for kind in ORIGINAL:
        builder.NAME = "fork340"+kind
        builder.variant = lambda:variant(kind)
        builder.build(path)


if __name__ == "__main__":
    main((Path(sys.argv[1]) if len(sys.argv)>1 else OUT).resolve())
