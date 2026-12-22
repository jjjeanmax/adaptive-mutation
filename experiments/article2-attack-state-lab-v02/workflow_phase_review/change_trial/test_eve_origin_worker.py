"""Local pipe protocol checks with real one-operation child processes."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4


SCRIPT = Path(__file__).with_name('eve_origin_worker.py')


def uid():
    return uuid4().hex


def launch(session=None, task=None, version=1):
    return dict(op='launch', session=session or uid(), task=task or uid(), nonce=uid(),
                version=version, root=uid(), job=uid())


def pages(job):
    token = uid()
    return [dict(op='page', session=job['session'], task=job['task'], version=job['version'],
                 nonce=uid(), operation=token, part=i, data=bytes(range(64 * (i-1), 64*i)).hex())
            for i in (1, 2, 3)]


class OriginWorkerTests(unittest.TestCase):
    def run_batch(self, batch, *, worker=False, valid=False):
        with TemporaryDirectory() as folder:
            shutil.copyfile(SCRIPT, Path(folder) / SCRIPT.name)
            cmd = [sys.executable, '-I', '-B', '-u', SCRIPT.name]
            if worker:
                cmd.append('worker')
            raw = b''.join(item if isinstance(item, bytes) else json.dumps(item).encode() + b'\n'
                           for item in batch)
            result = subprocess.run(cmd, cwd=folder, input=raw, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
            self.assertEqual(result.stderr, b'')
            log = Path(folder) / 'journal.jsonl'
            if worker:
                self.assertFalse(log.exists())
            else:
                self.assertEqual(log.read_bytes(), result.stdout)
            return [json.loads(line) for line in result.stdout.splitlines()]

    def test_interleaved_sessions_versions_and_exact_echo(self):
        batch, jobs = [], []
        for _ in range(2):
            session = uid()
            tasks = uid(), uid()
            for version in (1, 2):
                pair = [launch(session, task, version) for task in tasks]
                jobs.extend(pair)
                batch.extend(pair)
                for left, right in zip(*map(pages, pair)):
                    batch.extend((right, left))
        outputs = self.run_batch(batch, valid=True)
        self.assertEqual(len(batch), len(outputs))
        processes, previous = {}, -1
        for seq, (request, row) in enumerate(zip(batch, outputs), 1):
            key = request['session'], request['task'], request['version']
            stamp = row['local_ns']
            self.assertGreater(stamp, previous)
            previous = stamp
            if request['op'] == 'launch':
                proc = row['process']
                self.assertRegex(proc, r'^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$')
                self.assertNotIn(proc, {p['process'] for p in processes.values()})
                processes[key] = dict(root=request['root'], job=request['job'], process=proc)
                self.assertEqual(row, dict(request, process=proc, seq=seq, local_ns=stamp))
            else:
                echo = dict(request)
                fp = sha256(bytes.fromhex(echo.pop('data'))).hexdigest()
                self.assertEqual(row, dict(echo, seq=seq, local_ns=stamp, sha256=fp, **processes[key]))
        self.assertEqual(len(processes), len(jobs))

    def test_invalid_transitions_leave_only_accepted_prefix(self):
        job = launch()
        second = launch(job['session'])
        first, middle, last = pages(job)
        for prefix, bad in [
                ([], dict(job, version=2)), ([], first), ([], dict(job, version=True)),
                ([], dict(job, nonce='bad')), ([], dict(job, role=3)),
                ([], b'{"op":"launch","op":"page"}\n'), ([], b'{}'),
                ([job], dict(job, nonce=uid())), ([job], launch(job['session'], job['task'], 2)),
                ([job, second], launch(job['session'])), ([job], middle), ([job], dict(first, part=True)),
                ([job], dict(first, data=middle['data'])), ([job], dict(first, nonce=job['nonce'])),
                ([job, first], dict(middle, operation=uid())), ([job, first], last),
                ([job, first, middle, last], dict(first, nonce=uid())),
                ([job, first, middle, last], dict(launch(), root=job['root'])),
                ([job, first, middle, last], dict(launch(), job=job['job'])),
                ([job, second, first], dict(pages(second)[0], operation=first['operation']))]:
            with self.subTest(length=len(prefix), bad=bad):
                self.assertEqual(len(self.run_batch([*prefix, bad])), len(prefix))
        self.assertEqual(len(self.run_batch([job, first])), 2)

    def test_worker_rejects_rebinding_without_dispatcher(self):
        job = launch()
        first, middle, last = pages(job)
        for changes in (dict(root=job['root']), dict(job=job['job']), dict(process=uid()),
                        dict(task=uid()), dict(session=uid()), dict(version=2), dict(operation=uid()),
                        dict(part=1), dict(nonce=first['nonce']), dict(data=first['data'])):
            with self.subTest(changes=changes):
                self.assertEqual(len(self.run_batch([job, first, dict(middle, **changes)], worker=True)), 2)
        replies = self.run_batch([job, first, middle, last], worker=True, valid=True)
        self.assertEqual(len(replies), 4)
        self.assertEqual(len({r['process'] for r in replies}), 1)
        for r in replies[1:]:
            self.assertEqual((r['root'], r['job']), (job['root'], job['job']))

    def test_worker_exits_after_last_page_without_eof(self):
        job = launch()
        cmd = [sys.executable, '-I', '-B', '-u', str(SCRIPT.resolve()), 'worker']
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                for request in (job, *pages(job)):
                    child.stdin.write(json.dumps(request).encode() + b'\n')
                    child.stdin.flush()
                    self.assertTrue(child.stdout.readline())
                self.assertEqual(child.wait(timeout=5), 0)
                self.assertEqual(child.stdout.read(), b'')
            finally:
                if child.poll() is None:
                    child.kill()

    def test_one_version_is_a_complete_run(self):
        job = launch()
        self.assertEqual(len(self.run_batch([job, *pages(job)], valid=True)), 4)
