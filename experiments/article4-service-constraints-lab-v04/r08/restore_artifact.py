"""Verify and restore a received r08 artifact without executing the fixture.

This delivery utility is separate from the preregistered measurement and
analysis programs. Every member is validated before any file is written.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile


def sha(payload):
    return hashlib.sha256(payload).hexdigest()


def read_json(payload):
    def object_pairs(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('Duplicate JSON key: ' + key)
            value[key] = item
        return value

    def nonfinite(value):
        raise ValueError('Nonfinite JSON value: ' + value)

    return json.loads(payload, object_pairs_hook=object_pairs, parse_constant=nonfinite)


def member_path(name, directory=False):
    if not isinstance(name, str) or not name or '\\' in name or '\x00' in name:
        raise ValueError('Unsafe archive member name')
    path = PurePosixPath(name)
    canonical = path.as_posix() + ('/' if directory else '')
    if (path.is_absolute() or not path.parts or '..' in path.parts
            or any(':' in part for part in path.parts) or canonical != name):
        raise ValueError('Unsafe archive member: ' + name)
    return path


def restore(archive_path, destination, request_path, expected_run_id, expected_commit, expected_digest=None):
    archive_path, destination = Path(archive_path), Path(destination)
    archive_digest = sha(archive_path.read_bytes())
    if expected_digest is not None and archive_digest != expected_digest.removeprefix('sha256:'):
        raise ValueError('Artifact archive digest differs from provider metadata')
    request_payload = Path(request_path).read_bytes()
    request = read_json(request_payload)
    if (request.get('schema') != 'r08-first-run-request-v1'
            or request.get('attempt') != 1 or request.get('maximum_windows') != 255
            or not isinstance(request.get('files_sha256'), dict)
            or len(request['files_sha256']) != 28):
        raise ValueError('Request does not declare the registered r08 first attempt and 28 inputs')
    for name, digest in request['files_sha256'].items():
        member_path(name)
        if not isinstance(digest, str) or re.fullmatch(r'[0-9a-f]{64}', digest) is None:
            raise ValueError('Invalid registered input digest: ' + name)
    for parent in (destination.absolute(), *destination.absolute().parents):
        if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
            raise ValueError('Destination and its parents must be regular directories')
    root = destination.resolve()
    pending = []
    with zipfile.ZipFile(archive_path) as archive:
        members = archive.infolist()
        names = [item.filename for item in members]
        if len(names) != len(set(names)):
            raise ValueError('Duplicate archive members')
        if 'evidence_manifest.json' not in names:
            raise ValueError('Artifact has no root evidence manifest')
        if sum(item.file_size for item in members) > 256 * 1024 * 1024:
            raise ValueError('Artifact exceeds the declared delivery size limit')
        file_names, directory_names = set(), set()
        for item in members:
            member_path(item.filename, item.is_dir())
            kind = stat.S_IFMT(item.external_attr >> 16)
            allowed_kind = stat.S_IFDIR if item.is_dir() else stat.S_IFREG
            if item.orig_filename != item.filename or kind not in (0, allowed_kind):
                raise ValueError('Nonregular or ambiguous archive member: ' + item.filename)
            if item.is_dir():
                if item.file_size != 0:
                    raise ValueError('Directory entry has file contents: ' + item.filename)
                directory_names.add(item.filename)
            else:
                file_names.add(item.filename)
        manifest_payload = archive.read('evidence_manifest.json')
        manifest = read_json(manifest_payload)
        if (manifest.get('schema') != 'r08-evidence-manifest-v1'
                or not isinstance(manifest.get('files'), dict)):
            raise ValueError('Unknown evidence manifest schema')
        for name, recorded in manifest['files'].items():
            member_path(name)
            if (not isinstance(recorded, dict) or type(recorded.get('bytes')) is not int
                    or recorded['bytes'] < 0 or not isinstance(recorded.get('sha256'), str)
                    or re.fullmatch(r'[0-9a-f]{64}', recorded['sha256']) is None):
                raise ValueError('Invalid member metadata: ' + name)
        if 'evidence_manifest.json' in manifest['files']:
            raise ValueError('Evidence manifest cannot contain its own file digest')
        expected_files = set(manifest['files']) | {'evidence_manifest.json'}
        if file_names != expected_files:
            raise ValueError('Missing or additional archive members')
        parents = {parent.as_posix() for name in expected_files
                   for parent in PurePosixPath(name).parents if parent.parts}
        if file_names & parents:
            raise ValueError('An archive file is also the parent of another file')
        if not directory_names <= {name + '/' for name in parents}:
            raise ValueError('Directory entry is not a parent of an expected file')
        contents = {}
        for item in members:
            name = item.filename
            payload = archive.read(item)
            if item.is_dir():
                if payload:
                    raise ValueError('Directory entry is not empty: ' + name)
                continue
            if name != 'evidence_manifest.json':
                recorded = manifest['files'][name]
                if len(payload) != recorded['bytes'] or sha(payload) != recorded['sha256']:
                    raise ValueError('Member bytes or SHA256 differ: ' + name)
            contents[name] = payload
        prefix = 'source_snapshot/'
        request_name = prefix + 'experiments/article4-service-constraints-lab-v04/r08/RUN_REQUEST.json'
        expected_snapshot = {prefix + name for name in request['files_sha256']} | {request_name}
        if {name for name in contents if name.startswith(prefix)} != expected_snapshot:
            raise ValueError('Snapshot does not contain exactly 28 registered inputs and the published request')
        if contents.get(request_name) != request_payload:
            raise ValueError('Published request differs from the artifact snapshot')
        for name, digest in request['files_sha256'].items():
            if sha(contents[prefix + name]) != digest:
                raise ValueError('Snapshot does not match registered input: ' + name)
        if not {'environment.json', 'series_state.json'} <= set(contents):
            raise ValueError('Missing environment or attempt state')
        environment = read_json(contents['environment.json'])
        github = environment['github']
        if (str(github['run_id']) != str(expected_run_id) or github['sha'] != expected_commit
                or str(github['run_attempt']) != '1' or github['runner_environment'] != 'github-hosted'):
            raise ValueError('Artifact does not belong to the assigned CI attempt')
        state = read_json(contents['series_state.json'])
        if state['registered_commit'] != request['registered_commit'] or state['run_commit'] != expected_commit:
            raise ValueError('Attempt lineage differs')
        raw_count = sum(name.startswith('data/') and name.endswith('.json.gz') for name in contents)
        if (manifest.get('attempt_status') != state.get('status')
                or manifest.get('observed_windows') != state.get('observed_windows')
                or manifest.get('raw_window_files') != raw_count
                or manifest.get('new_physical_windows_created_by_packaging') != 0):
            raise ValueError('Manifest attempt status or physical-window accounting differs')
        if state.get('status') == 'completed':
            if not {'analysis_final/summary.json', 'transfer_audit.json'} <= set(contents):
                raise ValueError('Completed attempt has no final independent audits')
            summary = read_json(contents['analysis_final/summary.json'])
            transfer = read_json(contents['transfer_audit.json'])
            observed = state.get('observed_windows')
            conditional = state.get('unexecuted_conditional_windows')
            if (type(observed) is not int or type(conditional) is not int
                    or (observed, conditional) not in {(39, 216), (165, 90), (255, 0)}
                    or raw_count != observed
                    or summary.get('audit_passed') is not True
                    or summary.get('assigned_lifecycle_fully_accounted') is not True
                    or summary.get('observed_windows') != observed
                    or summary.get('unexecuted_conditional_windows') != conditional
                    or transfer.get('audit_passed') is not True):
                raise ValueError('Completed attempt is missing or contradicts independently audited windows')
        for name, payload in contents.items():
            target = root.joinpath(*PurePosixPath(name).parts)
            for parent in target.parents:
                if parent == root:
                    break
                if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
                    raise ValueError('Unsafe destination parent: ' + name)
            if not target.resolve().is_relative_to(root):
                raise ValueError('Destination escapes the requested directory')
            if target.exists() or target.is_symlink():
                if target.is_symlink() or not target.is_file() or target.read_bytes() != payload:
                    raise ValueError('Refusing to overwrite conflicting evidence: ' + name)
            else:
                pending.append((target, payload))
    for path, payload in pending:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as handle:
            handle.write(payload)
    return {'verified': True, 'verified_utc': datetime.now(timezone.utc).isoformat(),
            'archive_sha256': archive_digest, 'archive_bytes': archive_path.stat().st_size,
            'files_verified': len(contents), 'created_files': len(pending),
            'directory_entries_verified': len(directory_names),
            'registered_input_files_verified': len(request['files_sha256']),
            'provider_archive_digest_verified': expected_digest is not None,
            'run_id': str(expected_run_id), 'run_commit': expected_commit,
            'attempt_status': state['status'], 'observed_windows': state.get('observed_windows'),
            'new_physical_windows': 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--destination', type=Path, required=True)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--run-commit', required=True)
    parser.add_argument('--artifact-digest')
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    result = restore(args.archive, args.destination, args.request, args.run_id, args.run_commit, args.artifact_digest)
    with args.report.open('x', encoding='utf-8') as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
