"""Publish the two owned-client control tokens only after content and custody.

The exact source is embeddable in the existing root owner. This is local
control transport, never source evidence, a role approval or ground truth.
"""
import hashlib

ATOMIC_CONTROL_PUBLISHER_SOURCE = '''def atomic_control_token(directory, filename, payload_bytes, *, uid, gid):
    import os
    import secrets
    import stat
    from pathlib import Path
    if filename not in ("continue-background-v4.json", "continue-progression-v4.json"):
        raise ValueError("closed_owned_control_filename_required")
    if type(payload_bytes) is not bytes or not 0 < len(payload_bytes) <= 4096:
        raise ValueError("bounded_nonempty_control_bytes_required")
    if any(type(v) is not int or v < 0 for v in (uid, gid)):
        raise ValueError("exact_control_uid_gid_required")
    path = Path(directory)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("absolute_control_directory_without_traversal_required")
    if os.name != "posix":
        raise OSError("atomic_owned_control_requires_POSIX_directory_FDs")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open("/", flags)
    temporary = None
    temporary_fd = file_fd = None
    temporary_identity = None
    try:
        for part in path.parts[1:]:
            next_fd = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = next_fd
        info = os.fstat(parent)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("exact_private_owned_control_directory_required")
        try:
            os.stat(filename, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("control_target_already_exists")
        temporary = ".root-control-" + secrets.token_hex(16)
        os.mkdir(temporary, 0o700, dir_fd=parent)
        temporary_fd = os.open(temporary, flags, dir_fd=parent)
        temp_info = os.fstat(temporary_fd)
        temporary_identity = (temp_info.st_dev, temp_info.st_ino)
        if temp_info.st_uid != os.geteuid() or stat.S_IMODE(temp_info.st_mode) != 0o700:
            raise ValueError("private_control_staging_custody_changed")
        file_fd = os.open("payload", os.O_WRONLY | os.O_CREAT | os.O_EXCL
                          | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=temporary_fd)
        os.fchmod(file_fd, 0o600)
        offset = 0
        while offset < len(payload_bytes):
            try:
                written = os.write(file_fd, payload_bytes[offset:])
            except InterruptedError:
                continue
            if written <= 0:
                raise OSError("control_payload_write_made_no_progress")
            offset += written
        os.fchown(file_fd, uid, gid)
        os.fsync(file_fd)
        final = os.fstat(file_fd)
        if (final.st_uid != uid or final.st_gid != gid or final.st_size != len(payload_bytes)
                or stat.S_IMODE(final.st_mode) != 0o600 or final.st_nlink != 1):
            raise ValueError("complete_owned_control_payload_required")
        os.link("payload", filename, src_dir_fd=temporary_fd, dst_dir_fd=parent,
                follow_symlinks=False)
        os.unlink("payload", dir_fd=temporary_fd)
        os.fsync(parent)
        return {"published": True, "bytes": final.st_size, "uid": uid, "gid": gid,
                "mode": "0600", "source_evidence_or_GT": False}
    finally:
        if file_fd is not None:
            os.close(file_fd)
        try:
            if temporary_fd is not None:
                try:
                    os.unlink("payload", dir_fd=temporary_fd)
                except FileNotFoundError:
                    pass
                os.close(temporary_fd)
            if temporary_identity is not None:
                current = os.stat(temporary, dir_fd=parent, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != temporary_identity:
                    raise ValueError("private_control_staging_directory_replaced")
                os.rmdir(temporary, dir_fd=parent)
                os.fsync(parent)
        finally:
            os.close(parent)
'''

ATOMIC_CONTROL_PUBLISHER_SHA256 = hashlib.sha256(
    ATOMIC_CONTROL_PUBLISHER_SOURCE.encode("utf-8")).hexdigest()
exec(compile(ATOMIC_CONTROL_PUBLISHER_SOURCE, __file__ + ":publisher", "exec"))
