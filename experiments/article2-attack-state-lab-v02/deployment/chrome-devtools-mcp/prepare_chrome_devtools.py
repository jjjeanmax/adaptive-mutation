"""Verify/extract pinned official portable artifacts; never execute or configure MCP."""
from __future__ import annotations
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
import time
import urllib.parse
import urllib.request
import zipfile

ROOT = Path(r"F:\Recherche\tools\chrome-devtools-mcp")
NODE = "node-v24.22.2-win-x64"
SERVER = "chrome-devtools-mcp-1.12.0"
VERSIONS = {"node": "24.22.2", "chrome-devtools-mcp": "1.12.0"}
ARCHIVES = [
    (NODE + ".zip", f"https://nodejs.org/dist/v24.22.2/{NODE}.zip", "sha256",
     "ca1bff5d8ead13c9f2ea404a176db46bd430704d5b5113734049fa365e7799e2"),
    (SERVER + ".tgz", f"https://registry.npmjs.org/chrome-devtools-mcp/-/{SERVER}.tgz", "sha512",
     base64.b64decode("lAGpH0zXT1ZdaPefP1KK/MvxwihOlu7VGQ7p4wbhD9OhN17vUC4KWk/ImUYR9DE4s+7r4r0ySV4xr2OkTa7ZMA==").hex()),
]
MAX_ARCHIVE, MAX_EXPANDED, MAX_MEMBERS = 256 * 1024**2, 512 * 1024**2, 20000

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def guard(path):
    for item in (*reversed(path.parents), path):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                f"Symlink/reparse point refused: {item}")

def digest(path, algorithm="sha256"):
    guard(path)
    require(path.is_file() and path.stat().st_nlink == 1, f"Unexpected file/link: {path}")
    result = hashlib.new(algorithm)
    with path.open("rb") as stream:
        while block := stream.read(1024**2):
            result.update(block)
    return result.hexdigest()

class FixedHttpsRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        parsed = urllib.parse.urlsplit(url)
        require(parsed.scheme == "https" and parsed.hostname in {"nodejs.org", "registry.npmjs.org"}, "Unapproved download redirect")
        return super().redirect_request(request, fp, code, message, headers, url)

def fetch(name, url, algorithm, expected):
    final = ROOT / "downloads" / name
    partial = final.with_name(name + ".partial")
    if final.exists():
        require(digest(final, algorithm) == expected, f"Existing archive checksum mismatch: {name}")
        return final
    guard(partial)
    present = partial.exists()
    require(not present or partial.is_file() and partial.stat().st_nlink == 1, "Unexpected partial file/link")
    offset = partial.stat().st_size if partial.exists() else 0
    require(offset <= MAX_ARCHIVE, "Partial archive exceeds limit")
    if not offset or digest(partial, algorithm) != expected:
        headers = {"Range": f"bytes={offset}-"} if offset else {}
        opener = urllib.request.build_opener(FixedHttpsRedirect())
        with opener.open(urllib.request.Request(url, headers=headers), timeout=30) as response:
            if offset:
                match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", response.headers.get("Content-Range", ""))
                require(response.status == 206 and match and int(match[1]) == offset and
                        offset <= int(match[2]) < int(match[3]) <= MAX_ARCHIVE, "Server refused exact resumable range; partial retained")
            else:
                require(response.status == 200, "Unexpected download response")
            deadline, total = time.monotonic() + 600, offset
            with partial.open("ab" if present else "xb") as output:
                while True:
                    require(time.monotonic() < deadline, "Download deadline exceeded; partial retained")
                    block = response.read1(1024**2)
                    if not block:
                        break
                    total += len(block)
                    require(total <= MAX_ARCHIVE, "Archive exceeds download limit")
                    output.write(block)
                output.flush()
                os.fsync(output.fileno())
    require(digest(partial, algorithm) == expected, f"Downloaded archive checksum mismatch: {name}; partial retained")
    partial.rename(final)  # Windows rename refuses an existing destination.
    return final

def safe_parts(name, prefix, directory):
    require(not name.startswith("/") and "\\" not in name, f"Unsafe archive path: {name}")
    parts = name.rstrip("/").split("/")
    require(parts[0] == prefix, f"Unexpected archive root: {name}")
    for part in parts:
        require(part not in {"", ".", ".."} and len(part) <= 255 and
                not re.search(r'[\x00-\x1f<>:"|?*]', part) and not part.endswith((" ", ".")) and
                not re.fullmatch(r"(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", part), f"Unsafe Windows archive component: {name}")
    require(len(parts) > 1 or directory, "Archive root cannot be a file")
    return tuple(parts[1:])

def unpack(archive, destination, prefix, zipped):
    require(not destination.exists() or not any(destination.iterdir()), f"Existing extraction tree retained: {destination}")
    with zipfile.ZipFile(archive) if zipped else tarfile.open(archive, "r:gz") as source:
        members = source.infolist() if zipped else source.getmembers()
        require(len(members) <= MAX_MEMBERS, "Archive member limit exceeded")
        prepared, names, casing, total = [], {}, {}, 0
        for member in members:
            directory = member.is_dir() if zipped else member.isdir()
            mode = stat.S_IFMT(member.external_attr >> 16) if zipped else 0
            require(mode in {0, stat.S_IFREG, stat.S_IFDIR} if zipped else member.isdir() or member.isfile(), "Archive links/special files refused")
            parts = safe_parts(member.filename if zipped else member.name, prefix, directory)
            if not parts:
                continue
            for depth in range(1, len(parts) + 1):
                canonical = parts[:depth]
                require(casing.setdefault("/".join(canonical).casefold(), canonical) == canonical, "Archive case collision")
            key = "/".join(parts).casefold()
            require(key not in names, "Duplicate/case-colliding archive path")
            names[key] = (parts, directory)
            size = member.file_size if zipped else member.size
            total += size
            require(0 <= size <= MAX_EXPANDED and total <= MAX_EXPANDED, "Expanded archive limit exceeded")
            prepared.append((member, parts, directory, size))
        for _, parts, _, _ in prepared:
            for depth in range(1, len(parts)):
                parent = names.get("/".join(parts[:depth]).casefold())
                require(parent is None or (parent[0] == parts[:depth] and parent[1]), "Archive parent path collision")
        destination.mkdir(exist_ok=True)
        for member, parts, directory, size in prepared:
            target = destination.joinpath(*parts)
            guard(target)
            target.parent.mkdir(parents=True, exist_ok=True)
            if directory:
                target.mkdir(exist_ok=True)
                continue
            with source.open(member) if zipped else source.extractfile(member) as data, target.open("xb") as output:
                copied = 0
                while block := data.read(1024**2):
                    copied += len(block)
                    require(copied <= size, "Archive member exceeds declared size")
                    output.write(block)
                require(copied == size, "Archive member is truncated")

def installed_files():
    result, stack = {}, [ROOT / "runtime", ROOT / "server"]
    while stack:
        for item in stack.pop().iterdir():
            guard(item)
            if item.is_dir():
                stack.append(item)
            else:
                result[item.relative_to(ROOT).as_posix()] = digest(item)
    return result

def main():
    require(os.name == "nt" and len(sys.argv) == 1, "Run on Windows without arguments")
    guard(ROOT)
    ROOT.mkdir(parents=True, exist_ok=True)
    allowed = {"downloads", "runtime", "server", "profile", "manifest.json"}
    for item in ROOT.iterdir():
        guard(item)
        require(item.name in allowed, f"Unexpected existing installation entry: {item}")
    for name in ("downloads", "runtime", "server", "profile"):
        (ROOT / name).mkdir(exist_ok=True)
    allowed_downloads = {name + suffix for name, *_ in ARCHIVES for suffix in ("", ".partial")}
    require(all(item.name in allowed_downloads for item in (ROOT / "downloads").iterdir()), "Unexpected existing download")
    require(shutil.disk_usage(ROOT).free >= 2 * 1024**3, "At least 2 GiB free is required")
    sources = [{"url": url, "algorithm": algorithm, "digest": expected} for _, url, algorithm, expected in ARCHIVES]
    archives = [fetch(*spec) for spec in ARCHIVES]
    manifest = ROOT / "manifest.json"
    if manifest.exists():
        require(manifest.stat().st_size <= 8 * 1024**2, "Manifest exceeds size limit")
        record = json.loads(manifest.read_text(encoding="utf-8"))
        require(record.get("versions") == VERSIONS and record.get("archives") == sources and
                record.get("files") == installed_files(), "Existing installation differs; files retained")
    else:
        unpack(archives[0], ROOT / "runtime", NODE, True)
        unpack(archives[1], ROOT / "server", "package", False)
        require((ROOT / "runtime/node.exe").is_file() and (ROOT / "server/build/src/bin/chrome-devtools-mcp.js").is_file(), "Expected entrypoints missing")
        package_path = ROOT / "server/package.json"
        require(package_path.stat().st_size <= 1024**2, "Package metadata exceeds size limit")
        package = json.loads(package_path.read_text(encoding="utf-8"))
        require(package.get("version") == VERSIONS["chrome-devtools-mcp"] and not package.get("dependencies"), "Unexpected server version/dependencies")
        record = {"status": "verified_portable_artifacts", "versions": VERSIONS, "archives": sources,
                  "files": installed_files(), "scope": "Extraction only; no Chrome/MCP execution or Codex configuration."}
        with manifest.open("x", encoding="utf-8") as output:
            json.dump(record, output, indent=2)
            output.flush()
            os.fsync(output.fileno())
    print(json.dumps({"status": record["status"], "manifest": str(manifest), "versions": VERSIONS}))

if __name__ == "__main__":
    main()
