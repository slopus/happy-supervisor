"""Exercises the sandbox image's scripts in a scratch filesystem: happy-sandbox-start with a fake
supervisor and boot that record how they were called, and fetch-release.sh with fake downloads.

    python3 -m unittest discover -s deploy -p 'test_*.py'
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


START = Path(__file__).parent / 'sandbox-image' / 'happy-sandbox-start'

FAKE = r'''#!/usr/bin/python3
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
root = pathlib.Path(os.environ['MOCK_ROOT'])
seen = {k: os.environ[k] for k in ('HAPPY_JOIN_URL', 'HAPPY_JOIN_TOKEN', 'HAPPY_NODE_NAME') if k in os.environ}
with (root / 'events').open('a') as out:
    out.write(json.dumps([name, *args, seen]) + '\n')
if name == 'id':
    print(os.environ.get('MOCK_UID', '0'))
elif name == 'happy-supervisor' and args[0] == 'join':
    if os.environ.get('MOCK_JOIN_FAILS'):
        print('happy-supervisor: the join token is invalid, expired or spent (401)', file=sys.stderr)
        sys.exit(1)
    state = pathlib.Path(args[args.index('--state-dir') + 1]) / 'private'
    state.mkdir(parents=True, exist_ok=True)
    (state / 'credentials.json').write_text('{}')
elif name == 'happy-supervisor-boot':
    sys.exit(int(os.environ.get('MOCK_RUN_EXIT', '0')))
'''


class SandboxStart(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=os.environ.get('TMPDIR')))
        self.addCleanup(shutil.rmtree, self.root)
        stubs = self.root / 'stubs'
        stubs.mkdir()
        for name in ('id', 'happy-supervisor', 'happy-supervisor-boot'):
            (stubs / name).write_text(FAKE)
            (stubs / name).chmod(0o755)
        self.state = self.root / 'state'
        self.tasks = self.root / 'tasks'
        script = START.read_text()
        for path, stub in (('/var/lib/happy-supervisor', self.state),
                           ('/usr/local/bin/happy-supervisor-boot', stubs / 'happy-supervisor-boot'),
                           ('/usr/local/bin/happy-supervisor', stubs / 'happy-supervisor')):
            script = script.replace(f'={path}\n', f'={stub}\n')
        self.script = self.root / 'happy-sandbox-start'
        self.script.write_text(script)
        self.script.chmod(0o755)
        self.env = {
            'PATH': f'{stubs}:/usr/bin:/bin',
            'MOCK_ROOT': str(self.root),
            'NAMESPACE_DEVBOX_TASKS_DIR': str(self.tasks),
            'HAPPY_JOIN_URL': 'https://cluster.example/v0/supervisors/join',
            'HAPPY_JOIN_TOKEN': 'jt_secret',
        }

    def start(self, **env):
        (self.root / 'events').unlink(missing_ok=True)
        done = subprocess.run([str(self.script)], env={**self.env, **env},
                              capture_output=True, text=True)
        events = (self.root / 'events').read_text().splitlines() if (self.root / 'events').exists() else []
        return done, [json.loads(line) for line in events if json.loads(line)[0] != 'id']

    def test_the_first_start_joins_and_later_ones_reconnect(self):
        done, events = self.start(HAPPY_NODE_NAME='sandbox-1')
        self.assertEqual(done.returncode, 0, done.stderr)
        join = {'HAPPY_JOIN_URL': 'https://cluster.example/v0/supervisors/join',
                'HAPPY_JOIN_TOKEN': 'jt_secret', 'HAPPY_NODE_NAME': 'sandbox-1'}
        self.assertEqual(events, [
            ['happy-supervisor', 'join', '--url', 'https://cluster.example/v0/supervisors/join',
             '--name', 'sandbox-1', '--state-dir', str(self.state),
             '--workload-user', 'happy-workload', join],
            ['happy-supervisor', 'system', 'enable', '--state-dir', str(self.state), join],
            # The supervisor never sees the join variables.
            ['happy-supervisor-boot', 'run', '--dir', '/usr/local/lib/happy-supervisor',
             '--base', 'https://get.happy.engineering', '--', 'run', '--state-dir',
             str(self.state), '--workload-user', 'happy-workload', {}],
        ])
        self.assertTrue((self.tasks / 'happy-sandbox').exists())

        # A resume: the token is spent and not needed.
        (self.tasks / 'happy-sandbox').unlink()
        done, events = self.start(HAPPY_JOIN_TOKEN='')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([e[:2] for e in events], [['happy-supervisor-boot', 'run']])
        self.assertTrue((self.tasks / 'happy-sandbox').exists())

    def test_a_revoked_node_exits_zero_and_lets_the_machine_idle(self):
        done, _ = self.start(MOCK_RUN_EXIT='3')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn('revoked', done.stderr)
        self.assertFalse((self.tasks / 'happy-sandbox').exists())
        done, _ = self.start(MOCK_RUN_EXIT='1')
        self.assertEqual(done.returncode, 1)

    def test_a_first_start_without_a_token_or_a_join_fails(self):
        done, events = self.start(HAPPY_JOIN_TOKEN='')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('HAPPY_JOIN_TOKEN is not set', done.stderr)
        self.assertEqual(events, [])
        done, events = self.start(MOCK_JOIN_FAILS='1')
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual([e[:2] for e in events], [['happy-supervisor', 'join']])
        self.assertFalse((self.state / 'private' / 'credentials.json').exists())

    def test_it_runs_only_as_root(self):
        done, events = self.start(MOCK_UID='1000')
        self.assertEqual(done.returncode, 1)
        self.assertIn('runs as root', done.stderr)
        self.assertEqual(events, [])


FETCH = Path(__file__).parent / 'sandbox-image' / 'fetch-release.sh'

DOWNLOAD = r'''#!/usr/bin/python3
import os, pathlib, shutil, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
root = pathlib.Path(os.environ['MOCK_ROOT'])
if name == 'curl':
    shutil.copyfile(root / 'release' / args[-1].rsplit('/', 1)[-1], args[args.index('-o') + 1])
elif name == 'minisign':
    sys.exit(1 if os.environ.get('MOCK_BAD_SIGNATURE') else 0)
elif name == 'uname':
    print('x86_64')
'''


class FetchRelease(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=os.environ.get('TMPDIR')))
        self.addCleanup(shutil.rmtree, self.root)
        stubs = self.root / 'stubs'
        stubs.mkdir()
        for name in ('curl', 'minisign', 'uname'):
            (stubs / name).write_text(DOWNLOAD)
            (stubs / name).chmod(0o755)
        release = self.root / 'release'
        release.mkdir()
        (release / 'latest').write_text('0.2.19\n')
        sums = []
        for file in ('happy-supervisor-linux-x86_64', 'happy-supervisor-boot-linux-x86_64'):
            (release / file).write_bytes(file.encode())
            sums.append(f'{hashlib.sha256(file.encode()).hexdigest()}  {file}\n')
        (release / 'SHA256SUMS').write_text(''.join(sums))
        (release / 'SHA256SUMS.minisig').write_text('signature')
        self.env = {'PATH': f'{stubs}:/usr/bin:/bin', 'MOCK_ROOT': str(self.root)}
        self.out = self.root / 'out'

    def fetch(self, *args, **env):
        return subprocess.run(['sh', str(FETCH), str(self.out), *args], env={**self.env, **env},
                              capture_output=True, text=True)

    def test_it_fetches_the_latest_release_checked(self):
        done = self.fetch()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((self.out / 'VERSION').read_text(), '0.2.19\n')
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [
            'SHA256SUMS', 'SHA256SUMS.minisig', 'VERSION',
            'happy-supervisor-boot-linux-x86_64', 'happy-supervisor-linux-x86_64'])

    def test_it_refuses_a_bad_signature_or_checksum(self):
        done = self.fetch('0.2.19', MOCK_BAD_SIGNATURE='1')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('not signed by the release key', done.stderr)
        (self.root / 'release' / 'happy-supervisor-linux-x86_64').write_bytes(b'changed')
        done = self.fetch('0.2.19')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('checksum mismatch for happy-supervisor-linux-x86_64', done.stderr)
        done = self.fetch('../0.2.19')
        self.assertIn("bad version '../0.2.19'", done.stderr)


IMAGE = Path(__file__).parent / 'sandbox-image'


def instructions(text):
    """The Dockerfile's instructions as Docker reads them: comment lines dropped, each line ending
    in a backslash joined to the next without the backslash and newline."""
    out, current = [], ''
    for line in text.splitlines():
        if line.lstrip().startswith('#') or (not line.strip() and not current):
            continue
        if line.endswith('\\'):
            current += line[:-1]
            continue
        out.append(current + line)
        current = ''
    assert not current, 'the Dockerfile ends inside a line continuation'
    return [tuple((line.strip().split(None, 1) + [''])[:2]) for line in out]


class SandboxDockerfile(unittest.TestCase):
    def setUp(self):
        self.text = (IMAGE / 'Dockerfile').read_text()

    def test_it_is_generated_from_the_scripts(self):
        done = subprocess.run(['python3', str(IMAGE / 'generate.py'), '--check'],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_it_needs_no_build_context_and_has_one_stage(self):
        # What every provider's builder takes: no files to COPY or ADD (none can upload a
        # context), one stage and no heredocs (E2B's), and no start command (E2B's).
        steps = instructions(self.text)
        self.assertEqual([k for k, _ in steps if k == 'FROM'], ['FROM'])
        self.assertEqual(steps[0], ('FROM', 'debian:13-slim'))
        self.assertEqual(sorted({k for k, _ in steps}), ['ARG', 'FROM', 'RUN', 'USER', 'WORKDIR'])
        self.assertFalse([rest for _, rest in steps if '<<' in rest])
        self.assertEqual(steps[-2:], [('WORKDIR', '/'), ('USER', 'root')])

    def test_its_steps_write_the_scripts_byte_for_byte(self):
        root = Path(tempfile.mkdtemp(dir=os.environ.get('TMPDIR')))
        self.addCleanup(shutil.rmtree, root)
        embedded = [rest for kind, rest in instructions(self.text)
                    if kind == 'RUN' and rest.startswith("printf '%s\\n'")
                    and 'base64 -d' in rest]
        self.assertEqual(len(embedded), 2)
        for command in embedded:
            command = command.replace('/usr/local/bin/', f'{root}/')
            done = subprocess.run(['sh', '-c', command], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
        for name, source in (('fetch-release', 'fetch-release.sh'),
                             ('happy-sandbox-start', 'happy-sandbox-start')):
            self.assertEqual((root / name).read_bytes(), (IMAGE / source).read_bytes())
            self.assertTrue(os.access(root / name, os.X_OK))

    def test_the_release_step_fetches_checked_and_cleans_up(self):
        (release,) = [rest for kind, rest in instructions(self.text)
                      if kind == 'RUN' and 'fetch-release /tmp/release' in rest]
        self.assertTrue(release.startswith(
            'HAPPY_INSTALL_BASE="$HAPPY_INSTALL_BASE"'
            '         fetch-release /tmp/release "$HAPPY_SUPERVISOR_VERSION"'), release)
        self.assertIn('happy-supervisor-boot install --dir /usr/local/lib/happy-supervisor', release)
        self.assertTrue(release.endswith('rm -rf /tmp/release /usr/local/bin/fetch-release'))
        (packages,) = [rest for kind, rest in instructions(self.text)
                       if kind == 'RUN' and 'apt-get install' in rest]
        for package in ('bubblewrap', 'curl', 'minisign', 'ca-certificates', 'git'):
            self.assertIn(f' {package} ', packages)


if __name__ == '__main__':
    unittest.main()
