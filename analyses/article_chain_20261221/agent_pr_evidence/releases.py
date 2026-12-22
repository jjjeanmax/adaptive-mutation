"""Fetch only pinned release metadata and parquet archives into memory."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
from urllib.request import urlopen


AGENT = "https://huggingface.co/datasets/risenlab/agentlogs/resolve/26d873c4774c19038b3bfe53acf5931bf5d5798f/"
AIDEV = "https://huggingface.co/datasets/hao-li/AIDev-7.6M/resolve/bebd85fceee94d57e8813320e479682e00a292b7/"
FILES = {
    "agent_tasks/part_00000_of_00001.parquet":
        (83682890, "d6754ac41823f9321bbff73ffa06fdd1c395e3c7b082715d2f5ba6792dec85e5"),
    "agent_sessions/part_00000_of_00003.parquet":
        (87550478, "15122865a7cece4d24ccba24eeb774a6d776d68e306345f02f20d8c4b426bad5"),
    "agent_sessions/part_00001_of_00003.parquet":
        (88159082, "83d15bb3a45aaaef40dc760e231a2ecd40afc168e141278e157614a4c6ce3986"),
    "agent_sessions/part_00002_of_00003.parquet":
        (67354251, "a6e796d42d1858da67bac9ff1a2c84f9b31e50515ce770f0ece976b3388da994"),
    "pull_requests/part_00000_of_00005.parquet":
        (116206999, "a5e44cd60819a4223418799c47b8ed800de93122eadc4e85b5b6445b4a07e5ea"),
    "pull_requests/part_00001_of_00005.parquet":
        (110928834, "64a4dd5e87aa221479ccbce5373b37186d0a7e06a005c33e9c1d6da147f4eb9a"),
    "pull_requests/part_00002_of_00005.parquet":
        (111738071, "33a333113904598e43889fc2281a637281e62bbf377c1bdabaa6e45749b87dc3"),
    "pull_requests/part_00003_of_00005.parquet":
        (119221485, "37ed069e43f72d3c3d85e578e76a197c3bfd172465e919fe7c8bf86637be05c8"),
    "pull_requests/part_00004_of_00005.parquet":
        (25770916, "e2e7edeaca7f6310aa9d7b236bdf12774bdb8d66be4addc413c33507b76eacb8"),
    "pull_request.parquet":
        (362078556, "a9341e2ef692ae4220830b046da228000becc623a1591c5634728d78c331c32b"),
    "docs/schema/agent_task.md":
        (6367, "b783fd013f8e659552b0b5acd6a8e4ecc7682821556046a399b05117110644d6"),
    "docs/schema/agent_session.md":
        (5405, "51412be2b270172a8ce440b7dc4ba7d17b80d77fd0f55c9c19e0d7c3ba244f5a"),
    "docs/schema/pull_request.md":
        (9343, "c1c1d756198edd7abdbb8998dda7bccb0f0d1bcf0877519493b863fe5abd6e96"),
}


def read_release(path):
    size, digest = FILES[path]
    url = (AIDEV if path == "pull_request.parquet" else AGENT) + path
    for suffix in ("", "?download=true"):
        try:
            with urlopen(url + suffix, timeout=180) as response:
                raw = response.read(size + 1)
        except OSError:
            continue
        if len(raw) != size or sha256(raw).hexdigest() != digest:
            raise ValueError(f"unverified {path}")
        return BytesIO(raw)
    raise RuntimeError(f"unavailable {path}")


def inputs():
    with ThreadPoolExecutor(3) as pool:
        return dict(zip(FILES, pool.map(read_release, FILES), strict=True))
