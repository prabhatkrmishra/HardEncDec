"""End-to-end tests against the production executable and production KDF settings."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

EXE = str(Path(sys.argv.pop(1)).resolve())
# Written by commit 00abefe, with the test password below. Never use real keys here.
V3 = bytes.fromhex(
    '03f6de9e90a699dd9a5d087a90a607876c7c3e79ffc9acb68fe945686947'
    'f0799b6ee9fc1f3eb6b774d485ba3ade8d2aa56651768fc2dcb734823aad')
TEST_KEY = b'disposable-test-password'
KEY = ['--key-file', 'test.key']
BLOCK = 512 * 1024


class Case(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.key = self.root / 'test.key'
        self.key.write_bytes(TEST_KEY)
        self.addCleanup(self.assert_clean)

    def assert_clean(self):
        self.assertEqual(list(self.root.rglob('*.hedtmp')), [])

    def call(self, *args, data=b'', status=0):
        result = subprocess.run([EXE, *args], cwd=self.root, input=data,
                                capture_output=True, timeout=420)
        self.assertEqual(result.returncode, status, (result.stdout, result.stderr))
        if status:
            self.assertNotIn(b'[DONE]', result.stdout)
        self.assert_clean()
        return result.stdout + result.stderr


class Quick(Case):
    def test_keys(self):
        self.call('--generate-key', '--output', 'test.key', status=1)
        self.call('--generate-key', '--overwrite', status=1)
        self.assertEqual(self.key.read_bytes(), TEST_KEY)
        self.call('--generate-key', '--output', '🔑.key')
        key = self.root / '🔑.key'
        self.assertEqual(key.stat().st_size, 64)
        if os.name == 'posix':
            self.assertEqual(key.stat().st_mode & 0o077, 0)

    def test_arguments_and_paths(self):
        self.call('--help')
        self.call('--decrypt', 'missing', status=1)
        self.call('--decrypt', '--encrypt', 'test.key', status=1)
        self.call('--encrypt', '--output', status=1)
        self.call('--encrypt', *KEY, '--password', 'test.key', status=1)
        self.call('test.key', data=b'c', status=2)
        (self.root / 'input').write_bytes(b'x')
        for target in ('input', 'test.key'):
            self.call('--encrypt', *KEY, '--overwrite', '--output', target, 'input', status=1)
        if os.name == 'posix':
            (self.root / 'link').symlink_to('input')
            self.call('--encrypt', *KEY, '--overwrite', '--output', 'link', 'input', status=1)
        self.call('--encrypt', '--password', 'input', data=b'one\ntwo\n', status=1)
        self.call('--encrypt', '--password', 'input', data=b'\xf0\x80\x80\x80\n', status=1)
        self.assertEqual(self.key.read_bytes(), TEST_KEY)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux terminal')
    def test_terminal_editing(self):
        import fcntl
        import pty
        import select
        import struct
        import termios
        prefix = 'a' * 25
        (self.root / 'output').mkdir()
        (self.root / (prefix + 'café')).write_bytes(V3)
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 12, 26, 0, 0))
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        settings = termios.tcgetattr(slave)
        with subprocess.Popen([EXE], cwd=self.root, stdin=slave, stdout=slave, stderr=slave) as proc:
            def prompt(marker, reply):
                deadline = time.monotonic() + 10
                text = b''
                while marker not in text:
                    self.assertIsNone(proc.poll(), text)
                    self.assertLess(time.monotonic(), deadline, text)
                    if select.select([master], [], [], 0.1)[0]:
                        text += os.read(master, 4096)
                os.write(master, reply)
                return text
            try:
                prompt(b'Choose option', b'\x1b[A2')
                # Move across a multibyte character, remove it, and insert in the middle.
                prompt(b'Enter file path', (prefix + 'c🌱é\x1b[D\x7faf\x1b[C\x1b[H\n').encode())
                text = prompt(b'[e/D/c]', b'\x1b[Dd')
                self.assertIn(b'\x1b[2K', text)
                # Both rows remain visible, even after moving back to the first.
                self.assertIn((prefix + '\ncafé').encode(), text.replace(b'\r', b''))
                self.assertIn(b'\x1b[1A', text)
                self.assertIn(('Input: ' + prefix + 'café').encode(), text)
                prompt(b'Output path', b'Xutput/ile\x1b[H\x1b[3~o\x1b[1;5Cf\x1b[F.txt'
                       b'\x1b[1;5Dnew-\n')
                text = prompt(b'[p/k/f/c]', b'p')
                self.assertIn(b'Output: output/new-file.txt', text)
                prompt(b'Enter password', 'secret🍀\x1b[D!\x1b[3~\x03'.encode())
                out, _ = proc.communicate(timeout=10)
                self.assertEqual(proc.returncode, 2, out)
                self.assertEqual(termios.tcgetattr(slave), settings)
                self.assertTrue(select.select([master], [], [], 1)[0])
                text = os.read(master, 4096)
                self.assertNotIn(b'secret', text)
                self.assertNotIn('🍀'.encode(), text)
                self.assertIn(b'*******', text)
                self.assertIn(b'********', text)
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_inspection(self):
        (self.root / 'file').write_bytes(V3)
        self.assertIn(b'4.1.0', self.call('--version'))
        out = self.call('--info', 'file')
        self.assertIn(b'Unverified header', out)
        self.assertIn(b'Payload: 15 bytes', out)
        self.assertNotIn(b'Deriving key', out)
        self.call('--verify', '--output', 'bad', 'file', status=1)
        self.assertIn(b'active key', self.call('--encrypt', *KEY, 'test.key', status=1))
        self.assertFalse((self.root / 'bad').exists())

    def test_prompt_options(self):
        (self.root / 'test file').write_bytes(V3)
        text = self.call(data=b'2"test file"\ni0')
        self.assertIn(b'Unverified header', text)
        self.call('--decrypt', '--restore-name', 'test file', status=1)
        self.call('--decrypt', '--restore-name', '--output', 'out', 'test file', status=1)
        text = self.call('--verify', '--password', '--max-password-bytes', '3', 'test file',
                         data='🦉\n'.encode(), status=1)
        self.assertIn(b'3 byte limit', text)
        self.assertNotIn(b'Deriving key', text)

    def test_preflight(self):
        for data in (V3[:44], b'plain' * 20, b'HARDENC\x05' + bytes(60),
                     b'HARDENC\x04' + bytes(60),
                     b'HARDENC\x04' + (100000000).to_bytes(4, 'big') + b'\xff\xff' + bytes(80)):
            (self.root / 'input').write_bytes(data)
            out = self.call('--decrypt', '--password', 'input', status=1)
            self.assertNotIn(b'Enter password', out)
            self.assertNotIn(b'Deriving key', out)
            self.assertFalse((self.root / 'input.decrypted').exists())


class Legacy(Case):
    def test_verify_only(self):
        (self.root / 'renamed').write_bytes(V3)
        result = self.call('--verify', *KEY, 'renamed')
        self.assertIn(b'Verification successful', result)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['renamed', 'test.key'])

    def test_renamed(self):
        (self.root / 'old.bin').write_bytes(V3)
        self.call('--decrypt', *KEY, 'old.bin')
        self.assertEqual((self.root / 'old.bin.decrypted').read_bytes(), b'legacy v3 test\n')
        self.assertEqual((self.root / 'old.bin').read_bytes(), V3)

    def test_menu(self):
        (self.root / '.enc').write_bytes(V3)
        result = self.call(data=b'2.enc\n\np' + TEST_KEY + b'\n0')
        self.assertNotIn(TEST_KEY, result)
        self.assertNotIn(b'Confirm password', result)
        self.assertEqual((self.root / '.enc.decrypted').read_bytes(), b'legacy v3 test\n')


class Renames(Case):
    def test_moved_unicode(self):
        original = 'दस्तावेज 🌱.enc'
        data = b'\x03' + bytes(range(256)) * 256
        (self.root / original).write_bytes(data)
        password = 'café测试🌱'.encode()
        result = self.call('--encrypt', '--password', original, data=(password + b'\n') * 2)
        self.assertIn(b'Confirm password', result)
        encoded = (self.root / (original + '.enc')).read_bytes()
        self.assertEqual(encoded[:8], b'HARDENC\x04')
        self.assertNotIn(original.encode(), encoded)
        self.assertEqual(len(encoded), 58 + len(original.encode()) + len(data))
        folder = self.root / 'new folder'
        folder.mkdir()
        for name, dest in [('report.pdf', 'report.pdf.decrypted'), ('noextension', 'noextension.decrypted'),
                           ('A.ENC', 'A'), ('file 空', 'file 空.decrypted')]:
            with self.subTest(name=name):
                source = folder / name
                source.write_bytes(encoded)
                result = self.call('--decrypt', '--password', source, data=password + b'\n')
                self.assertIn(original.encode(), result)
                self.assertNotIn(password, result)
                self.assertEqual((folder / dest).read_bytes(), data)
                self.assertEqual(source.read_bytes(), encoded)


class Boundaries(Case):
    def test_round_trips(self):
        for n in [0, 1, BLOCK-1, BLOCK, BLOCK+1]:
            with self.subTest(size=n):
                data = bytes((i % 251 for i in range(n)))
                name = 'x' * 230 if n == 1 and os.name == 'posix' else f'input{n}'
                (self.root / name).write_bytes(data)
                self.call('--encrypt', *KEY, name)
                renamed = self.root / f'file{n}'
                (self.root / (name + '.enc')).rename(renamed)
                restored = self.root / f'restored{n}'
                restored.write_bytes(b'old')
                self.call('--decrypt', *KEY, '--overwrite', '--output', restored, renamed)
                self.assertEqual(restored.read_bytes(), data)
                if os.name == 'posix':
                    self.assertEqual(restored.stat().st_mode & 0o077, 0)


class Failures(Case):
    def test_authentication(self):
        (self.root / 'source').write_bytes(b'private data')
        self.call('--encrypt', *KEY, '--output', 'encrypted', 'source')
        encoded = (self.root / 'encrypted').read_bytes()
        target = self.root / 'existing'
        target.write_bytes(b'keep this')
        for index in (None, 13, 42, -1):
            with self.subTest(change=index):
                edited = bytearray(encoded)
                if index is None:
                    self.key.write_bytes(b'wrong')
                else:
                    self.key.write_bytes(TEST_KEY)
                    edited[index] ^= 1
                (self.root / 'changed').write_bytes(edited)
                result = self.call('--decrypt', *KEY, '--overwrite', '--output', target,
                                   'changed', status=1)
                self.assertIn(b'Wrong password or tampered file', result)
                self.assertNotIn(b'Original filename', result)
                self.assertEqual(target.read_bytes(), b'keep this')
                self.assertFalse((self.root / 'changed.enc').exists())

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux resource limits')
    def test_write_failure(self):
        import resource
        import signal
        def limit_file_size():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (10, 10))
        (self.root / 'data').write_bytes(b'example')
        result = subprocess.run([EXE, '--encrypt', *KEY, 'data'], cwd=self.root,
                                capture_output=True, preexec_fn=limit_file_size, timeout=420)
        self.assertEqual(result.returncode, 1, result)
        self.assertIn(b'Write failed', result.stderr)
        self.assertFalse((self.root / 'data.enc').exists())


class Changes(Case):
    def test_during_derivation(self):
        for change in ('shrink', 'appeared', 'replaced'):
            with self.subTest(change=change):
                source = self.root / 'source'
                source.write_bytes(bytes(10000))
                target = self.root / 'source.enc'
                if change == 'replaced':
                    target.write_bytes(b'approved')
                with subprocess.Popen([EXE, '--encrypt', *KEY, '--overwrite', 'source'],
                                      cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      stdin=subprocess.DEVNULL) as proc:
                    try:
                        for line in proc.stdout:
                            if b'Deriving key' in line:
                                break
                        else:
                            self.fail('Derivation did not start')
                        self.assert_clean()
                        if change == 'shrink':
                            source.write_bytes(b'changed')
                        else:
                            target.write_bytes(b'new')
                        out, err = proc.communicate(timeout=420)
                        self.assertEqual(proc.returncode, 1, (out, err))
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                if change == 'shrink':
                    self.assertFalse(target.exists())
                else:
                    self.assertEqual(target.read_bytes(), b'new')
                    target.unlink()
                self.assert_clean()


if __name__ == '__main__':
    unittest.main(verbosity=2)
