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
# Created with the 4.1.0 binary at commit 66e939d, using TEST_KEY.
V4 = bytes.fromhex(
    '48415244454e430405f5e100000aa20bfce3d19444b44e5b0f370490dfe4'
    '4d684df09557feb0f8561fe75ca5635ecbfeadbf1bc94611c480ad5bfcd2'
    '20a5d24ccf4c4ff7ad0394be5e756a79fb3131003f5dc0')
# Created by 5.0.0 at 863ec5e with TEST_KEY and the bytes b'v5 cleanup test\n'.
V5 = bytes.fromhex(
    '48415244454e430505f5e100000600000000000000107928c834331713fab85e'
    '8763dc18e0e8f45447dafd7f23a45a925132bd1886286544f238e2c3e6d0874a'
    '74c43c08de100c45d2a80ef5cf302c6dab29769bb3dbf5debbe1062f27161fdcbb5424d927')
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

    def terminal(self, columns=80, rows=24):
        import pty
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        self.resize_terminal(slave, columns, rows)
        return master, slave

    def resize_terminal(self, fd, columns, rows=24):
        import fcntl
        import struct
        import termios
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, columns, 0, 0))

    def read_available(self, fd):
        import select
        text = b''
        while select.select([fd], [], [], 0)[0]:
            text += os.read(fd, 4096)
        return text

    def read_until(self, proc, fd, marker):
        import select
        deadline = time.monotonic() + 10
        text = b''
        while marker not in text:
            self.assertIsNone(proc.poll(), text)
            self.assertLess(time.monotonic(), deadline, text)
            if select.select([fd], [], [], 0.1)[0]:
                text += os.read(fd, 4096)
        return text

    def call(self, *args, data=b'', status=0):
        result = subprocess.run([EXE, *args], cwd=self.root, input=data,
                                capture_output=True, timeout=420)
        self.assertEqual(result.returncode, status, (result.stdout, result.stderr))
        if status:
            self.assertNotIn(b'[DONE]', result.stdout)
        self.assert_clean()
        return result.stdout + result.stderr


class Quick(Case):
    @unittest.skipUnless(os.name == 'posix', 'POSIX permissions')
    def test_output_permissions(self):
        folder = self.root / 'no write'
        folder.mkdir()
        cipher = folder / 'archive'
        cipher.write_bytes(V3)
        folder.chmod(0o500)
        self.addCleanup(folder.chmod, 0o700)
        if os.access(folder, os.W_OK):
            self.skipTest('User can bypass directory permissions')
        for args in [('--encrypt', '--output', folder / 'result'), ('--decrypt',)]:
            out = self.call(*args, '--password', cipher, status=1)
            self.assertIn(b'Cannot write to output directory', out)
            self.assertIn(b'no write', out)
            self.assertNotIn(b'Enter password', out)
            self.assertNotIn(b'Deriving key', out)
        self.assertIn(b'HardEncDec v3', self.call('--info', cipher))
        self.assertEqual(list(folder.iterdir()), [cipher])

    @unittest.skipUnless(os.name == 'posix', 'POSIX permissions')
    def test_partial_scan(self):
        folder = self.root / 'locked folder'
        folder.mkdir()
        (folder / 'inside').write_bytes(V3)
        folder.chmod(0)
        self.addCleanup(folder.chmod, 0o700)
        blocked = self.root / 'locked file'
        blocked.write_bytes(V3)
        blocked.chmod(0)
        self.addCleanup(blocked.chmod, 0o600)
        if os.access(folder, os.R_OK) or os.access(blocked, os.R_OK):
            self.skipTest('User can bypass permissions')
        (self.root / 'readable').mkdir()
        (self.root / 'readable' / 'one').write_bytes(V3)
        (self.root / 'two').write_bytes(V3)
        out = self.call('--info', '--recursive', '.', status=1)
        self.assertIn(b'Completed 2 of 2', out)
        self.assertIn(b'locked folder', out)
        self.assertIn(b'locked file', out)
        self.assertIn(b'Scan incomplete', out)
        self.assertEqual(out.count(b'Unverified header'), 2)

    @unittest.skipUnless(os.name == 'posix', 'POSIX filename limits')
    def test_long_names(self):
        limit = os.pathconf(self.root, 'PC_NAME_MAX')
        if not 64 <= limit <= 4096:
            self.skipTest('Unexpected filesystem name limit')
        name = '🌱' * (limit // 4) + 'a' * (limit % 4)
        (self.root / name).write_bytes(V3)
        for operation, suffix in [('--encrypt', '.enc'), ('--decrypt', '.decrypted')]:
            with self.subTest(operation=operation):
                suggested = '🌱' * ((limit - len(suffix)) // 4) + suffix
                (self.root / suggested).write_bytes(b'keep')
                numbered = '🌱' * ((limit - 4 - len(suffix)) // 4) + ' (1)' + suffix
                text = self.call(operation, '--password', '--overwrite', name, status=2)
                self.assertIn(('Output: ' + numbered).encode(), text)
                self.assertEqual((self.root / suggested).read_bytes(), b'keep')
                self.assertFalse((self.root / numbered).exists())
        text = self.call('--decrypt', '--password', '--output', name + 'x', name, status=1)
        self.assertIn(b'Output filename is too long', text)
        self.assertNotIn(b'Enter password', text)

    def test_keys(self):
        self.call('--generate-key', '--output', 'test.key', status=1)
        self.call('--generate-key', '--overwrite', status=1)
        self.assertEqual(self.key.read_bytes(), TEST_KEY)
        self.call('--generate-key', '--output', '🔑.key')
        key = self.root / '🔑.key'
        self.assertEqual(key.stat().st_size, 64)
        if os.name == 'posix':
            self.assertEqual(key.stat().st_mode & 0o077, 0)

    @unittest.skipUnless(os.name == 'posix', 'POSIX creation masks')
    def test_key_permissions(self):
        for mask in (0, 0o022, 0o077, 0o277, 0o477, 0o777):
            with self.subTest(mask=oct(mask)):
                key = self.root / f'new-{mask}.key'
                result = subprocess.run([EXE, '--generate-key', '--output', key], cwd=self.root,
                                        umask=mask, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result)
                self.assertEqual(key.stat().st_mode & 0o777, 0o600 & ~mask)
                self.assertEqual(key.stat().st_size, 64)
                self.assertEqual(b'without owner read permission' in result.stderr, bool(mask & 0o400))

    def test_redirected_editing_bytes(self):
        (self.root / 'source').write_bytes(V5)
        for byte in (b'\x08', b'\x7f'):
            edited = b'ab' + byte + b'c\r\n'
            for op, data in [('--encrypt', edited + b'ac\n'), ('--encrypt', b'ac\n' + edited),
                             ('--decrypt', edited), ('--verify', edited)]:
                with self.subTest(op=op, data=data):
                    out = self.call(op, '--password', 'source', data=data, status=1)
                    self.assertIn(b'Unsupported control character', out)
                    self.assertNotIn(b'Deriving key', out)
        self.assertFalse((self.root / 'source.enc').exists())
        self.assertFalse((self.root / 'source.decrypted').exists())

    def test_arguments_and_paths(self):
        self.call('--help')
        self.call('--decrypt', 'missing', status=1)
        self.call('--decrypt', '--encrypt', 'test.key', status=1)
        self.call('--encrypt', '--format', 'v4', 'test.key', status=1)
        self.call('--encrypt', '--output', status=1)
        self.call('--encrypt', '--password', '--output', './', '--unique', 'test.key', status=1)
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
    def test_terminal_banner_width(self):
        env = dict(os.environ, TERM='xterm', NO_COLOR='1', LC_ALL='C')
        master, slave = self.terminal()
        for columns in (1, 2, 10, 16, 26, 40, 48, 80):
            with self.subTest(columns=columns):
                self.resize_terminal(slave, columns)
                # Select a section and let EOF cancel the prompt.
                result = subprocess.run([EXE], input=b'1', cwd=self.root, stdout=slave,
                                        stderr=slave, env=env, timeout=5)
                self.assertEqual(result.returncode, 2)
                text = self.read_available(master)
                banner = text.split(b'\r\n\r\n', 1)[0].splitlines()
                width = max(1, columns - 1)
                self.assertTrue(banner[0].startswith(b'HardEncDec'[:width]))
                self.assertEqual(banner[-1], b'=' * min(43, width))
                self.assertTrue(all(len(line) <= width for line in banner), banner)
                self.assertIn(b'-' * min(48, width), text.splitlines())

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux terminal')
    def test_plain_terminal_prompts(self):
        (self.root / 'sample').write_bytes(V3)
        master, slave = self.terminal()
        with subprocess.Popen([EXE], cwd=self.root, env=dict(os.environ, TERM='dumb'),
                              stdin=slave, stdout=slave, stderr=slave) as proc:
            try:
                text = b''
                for prompt, keys in [(b'Choose option', b'2'), (b'Enter file path', b'sampX\x08le\n'),
                                     (b'[e/D/c]', b'v'), (b'[p/k/f/c]', b'p'),
                                     (b'Enter password', b'private\x12X\x08\x03')]:
                    text += self.read_until(proc, master, prompt)
                    os.write(master, keys)
                self.assertEqual(proc.wait(timeout=10), 2)
                text += self.read_available(master)
                self.assertIn(b'Input: sample', text)
                for token in (b'\x1b', b'private', b'Ctrl+R'):
                    self.assertNotIn(token, text)
            finally:
                if proc.poll() is None:
                    proc.kill()

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux terminal')
    def test_derivation_terminal_controls(self):
        import signal
        (self.root / 'sample').write_bytes(b'example')
        for term, no_color in [('dumb', ''), ('xterm', '1'), ('xterm', '')]:
            with self.subTest(term=term, no_color=no_color):
                master, slave = self.terminal()
                env = dict(os.environ, TERM=term, NO_COLOR=no_color)
                with subprocess.Popen([EXE, '--encrypt', '--password', 'sample'], cwd=self.root,
                                      stdin=subprocess.PIPE, stdout=slave, stderr=slave, env=env) as proc:
                    try:
                        proc.stdin.write(b'example\nexample\n')
                        proc.stdin.flush()
                        text = self.read_until(proc, master, b'Deriving key...')
                        proc.send_signal(signal.SIGINT)
                        self.assertEqual(proc.wait(timeout=3), 2)
                        text += self.read_available(master)
                        self.assertIn(b'Cancelled.', text)
                        if term == 'dumb':
                            self.assertNotIn(b'\x1b', text)
                            self.assertEqual(text.count(b'Deriving key...'), 1)
                        else:
                            self.assertIn(b'\x1b[2K', text)
                            if no_color:
                                self.assertNotRegex(text, rb'\x1b\[[0-9;]*m')
                            else:
                                self.assertIn(b'\x1b[33mCancelled.', text)
                    finally:
                        if proc.poll() is None:
                            proc.kill()

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux terminal')
    def test_terminal_password_with_redirected_stdout(self):
        import termios
        (self.root / 'sample').write_bytes(b'example')
        master, slave = self.terminal()
        settings = termios.tcgetattr(slave)
        with subprocess.Popen([EXE, '--encrypt', '--password', 'sample'], cwd=self.root,
                              stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                log = self.read_until(proc, proc.stdout.fileno(), b'Enter password')
                os.write(master, b'privateX\x08\x12-value\n')
                log += self.read_until(proc, proc.stdout.fileno(), b'Confirm password')
                os.write(master, b'\x12private-value\x1b')
                out, err = proc.communicate(timeout=10)
                log += out + err
                self.assertEqual(proc.returncode, 2, log)
                self.assertEqual(termios.tcgetattr(slave), settings)
                for token in (b'private', b'value', b'*', b'\x1b', b'Ctrl+R', b'Deriving key'):
                    self.assertNotIn(token, log)
            finally:
                if proc.poll() is None:
                    proc.kill()

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux terminal')
    def test_invalid_input_clears_revealed_password(self):
        master, slave = self.terminal()
        (self.root / 'sample').write_bytes(b'example')
        with subprocess.Popen([EXE, '--encrypt', '--password', 'sample'], cwd=self.root,
                              env=dict(os.environ, TERM='xterm'), stdin=slave, stdout=slave, stderr=slave) as proc:
            try:
                self.read_until(proc, master, b'Enter password')
                os.write(master, b'private\x12')
                self.read_until(proc, master, b'private')
                os.write(master, b'\xff')
                self.assertEqual(proc.wait(timeout=10), 1)
                text = self.read_available(master)
                self.assertIn(b'\x1b[2K', text)
                self.assertIn(b'invalid UTF-8', text)
                self.assertNotIn(b'private', text)
            finally:
                if proc.poll() is None:
                    proc.kill()

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux terminal')
    def test_terminal_editing(self):
        import select
        import termios
        (self.root / 'sample file').write_bytes(V3)
        prefix = 'a' * 25
        (self.root / 'output').mkdir()
        (self.root / (prefix + 'café')).write_bytes(V3)
        master, slave = self.terminal(columns=26, rows=12)
        settings = termios.tcgetattr(slave)
        with subprocess.Popen([EXE], cwd=self.root, env=dict(os.environ, TERM='xterm'),
                              stdin=slave, stdout=slave, stderr=slave) as proc:
            def prompt(marker, reply):
                text = self.read_until(proc, master, marker)
                os.write(master, reply)
                return text
            try:
                prompt(b'Choose option', b'2')
                prompt(b'Enter file path', b'"sam\t\n')
                self.assertIn(b'Input: sample file', prompt(b'[e/D/c]', b'v'))
                prompt(b'[p/k/f/c]', b'p')
                prompt(b'Enter password', b'shoQ\x08w\x12')
                prompt(b'show', b'\x12')
                prompt(b'****', b'\x1b')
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
        self.assertIn(b'5.0.1', self.call('--version'))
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

    def test_known_size(self):
        source = self.root / 'renamed'
        for data in [V3, V4]:
            source.write_bytes(data)
            self.assertIn(b'No stored length', self.call('--info', '--expected-size', '15', source))
            for damaged in (data[:-1], data + b'x'):
                source.write_bytes(damaged)
                for operation in ('--decrypt', '--verify'):
                    out = self.call(operation, '--password', '--expected-size', '15', source, status=1)
                    self.assertIn(b'length mismatch', out)
                    self.assertNotIn(b'Enter password', out)
                    self.assertNotIn(b'Deriving key', out)
        source.write_bytes(V4[:-15])  # Structurally empty, unauthenticated header.
        self.call('--info', '--expected-size', '0', source)
        for invalid in ('', '-1', '10x', '18446744073709551616'):
            self.call('--info', '--expected-size', invalid, source, status=1)
        self.call('--info', '--expected-size', '0', '--expected-size', '0', source, status=1)
        self.call('--verify', '--expected-size', '0', source, source, status=1)
        self.call('--encrypt', '--expected-size', '0', source, status=1)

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
    def test_v4_recovery(self):
        source = self.root / 'renamed'
        source.write_bytes(V4)
        self.call('--decrypt', '--expected-size', '15', '--restore-name', *KEY, source)
        self.assertEqual((self.root / 'sample.txt').read_bytes(), b'legacy v4 test\n')
        self.assertEqual(source.read_bytes(), V4)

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
        self.assertEqual(encoded[:8], b'HARDENC\x05')
        self.assertNotIn(original.encode(), encoded)
        self.assertEqual(len(encoded), 79 + len(original.encode()) + len(data))
        self.assertEqual(int.from_bytes(encoded[14:22], 'big'), len(data))
        for damaged in [encoded[:-1], encoded + b'x']:
            (self.root / 'damaged').write_bytes(damaged)
            result = self.call('--decrypt', '--password', 'damaged', status=1)
            self.assertIn(b'length mismatch', result)
            self.assertNotIn(b'Deriving key', result)
            self.assertNotIn(b'Enter password', result)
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
        for index in (None, 22, 63, -1):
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

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux output signals')
    def test_closed_progress_pipe(self):
        target = self.root / 'existing'
        target.write_bytes(b'keep')
        for data in (V4, V5):
            (self.root / 'source').write_bytes(data)
            with self.subTest(version=data[7]), subprocess.Popen(
                    [EXE, '--decrypt', *KEY, '--overwrite', '--output', target, 'source'],
                    cwd=self.root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE) as proc:
                try:
                    for line in proc.stdout:
                        if b'Deriving key' in line:
                            break
                    else:
                        self.fail('Derivation did not start')
                    proc.stdout.close()
                    self.assertEqual(proc.wait(timeout=420), 1)
                    self.assertIn(b'Cannot write to standard output', proc.stderr.read())
                    self.assertEqual(target.read_bytes(), b'keep')
                    self.assert_clean()
                finally:
                    if proc.poll() is None:
                        proc.kill()

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux resource limits')
    def test_write_failure(self):
        import resource
        import signal
        def limit_file_size():
            signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
            resource.setrlimit(resource.RLIMIT_FSIZE, (10, 10))
        target = self.root / 'existing'
        target.write_bytes(b'keep')
        for op, data in [('--encrypt', b'example'), ('--decrypt', V5)]:
            with self.subTest(operation=op):
                (self.root / 'data').write_bytes(data)
                result = subprocess.run([EXE, op, *KEY, '--overwrite', '--output', target, 'data'],
                                        cwd=self.root, capture_output=True,
                                        preexec_fn=limit_file_size, timeout=420)
                self.assertEqual(result.returncode, 1, result)
                self.assertIn(b'Write failed', result.stderr)
                self.assertEqual(target.read_bytes(), b'keep')
                self.assert_clean()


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


class Batch(Case):
    @unittest.skipUnless(os.name == 'posix', 'Directory symlinks')
    def test_linked_directory_arguments(self):
        nested = self.root / 'real' / 'sub'
        nested.mkdir(parents=True)
        (nested / 'private').write_bytes(V5)
        (self.root / 'alias').symlink_to('real', target_is_directory=True)
        for path in ('alias', 'alias/', 'alias/.', './alias//./', 'alias/sub', 'alias/sub/..',
                     'real/../alias/', str(self.root / 'alias') + '/.'):
            with self.subTest(path=path):
                out = self.call('--info', '--recursive', path, status=1)
                self.assertIn(b'Refusing to follow a directory link', out)
                self.assertNotIn(b'Unverified header', out)
        for path in ('real/', 'real/./', 'real/sub/..', '.'):
            with self.subTest(path=path):
                out = self.call('--info', '--recursive', path)
                self.assertIn(b'Completed 1 of 1', out)
        (self.root / 'other').write_bytes(V3)
        out = self.call('--info', '--recursive', 'other', 'alias/.', status=1)
        self.assertIn(b'Scan incomplete', out)
        self.assertIn(b'Completed 1 of 1', out)
        self.assertNotIn(b'private', out)

    def test_reserved_filenames(self):
        folder = self.root / 'folder'
        folder.mkdir()
        (folder / 'plain').write_bytes(b'plain file')
        (folder / 'encrypted').write_bytes(V3)
        for name in ('.key', '.hedtmp', '.KEY', '.HEdTmp', 'other.key', 'item.hedtmp'):
            reserved = folder / name
            try:
                for data, args, code in [(V5, ['--info'], 0), (b'plain', ['--encrypt', '--password'], 2)]:
                    with self.subTest(name=name, args=args):
                        reserved.write_bytes(data)
                        result = subprocess.run([EXE, *args, '--recursive', 'folder'], cwd=self.root,
                                                input=b'', capture_output=True, timeout=10)
                        self.assertEqual(result.returncode, code, result)
                        self.assertIn(b'Batch: 1 file(s)', result.stdout)
                        self.assertIn(b'encrypted' if code == 0 else b'plain', result.stdout)
                        self.assertEqual(reserved.read_bytes(), data)
            finally:
                reserved.unlink(missing_ok=True)
            self.assert_clean()

    def test_selection_and_errors(self):
        for name in ['one', 'two']:
            (self.root / name).write_bytes(V3)
        self.assertIn(b'Completed 2 of 2', self.call('--info', 'one', 'two', './one'))
        self.assertIn(b'Completed 1 of 2', self.call('--info', 'missing', 'one', status=1))
        self.call('--recursive', '.', status=1)
        out = self.call('--encrypt', *KEY, 'one', '.', status=1)
        self.assertNotIn(b'Deriving key', out)
        self.call('--encrypt', *KEY, '.', status=1)
        self.call('--decrypt', *KEY, '--overwrite', 'one', 'two', status=1)
        self.call('--encrypt', *KEY, '--output', 'out', 'one', 'two', status=1)
        self.call('--decrypt', '--preserve-metadata', 'one', status=1)
        self.call('--decrypt', '--unique', '--overwrite', 'one', status=1)
        self.assertNotIn(b'Deriving key', self.call('--encrypt', '--password', 'one', 'two',
                                                   data=b'wrong\nconfirmation\n', status=1))

    def test_do_not_process_an_output_as_an_input(self):
        source = self.root / 'plain'
        source.write_bytes(b'keep')
        result = subprocess.run([EXE, '--encrypt', *KEY, 'plain', 'plain.enc'],
                                cwd=self.root, capture_output=True, timeout=420)
        self.assertEqual(result.returncode, 1, result)
        self.assertIn(b'missing when the batch started', result.stderr)
        self.assertIn(b'Completed 1 of 2', result.stdout)
        self.assertEqual(source.read_bytes(), b'keep')
        self.assertEqual((self.root / 'plain.enc').read_bytes()[:8], b'HARDENC\x05')
        self.assertFalse((self.root / 'plain.enc.enc').exists())

    def test_folder_recovery(self):
        folder = self.root / 'folder'
        nested = folder / 'sub'
        nested.mkdir(parents=True)
        (nested / 'notes.txt.enc').write_bytes(V3)
        (nested / 'notes.txt').write_bytes(b'keep')
        (folder / 'no extension').write_bytes(V3)
        (folder / 'spare.KEY').write_bytes(V3)
        (folder / 'plain').write_bytes(b'plain' * 20)
        if os.name == 'posix':
            (folder / 'link').symlink_to('no extension')
            (nested / 'loop').symlink_to(folder, target_is_directory=True)
        out = self.call('--decrypt', '--recursive', '--password', folder, data=TEST_KEY + b'\n')
        self.assertIn(b'Completed 2 of 2', out)
        self.assertEqual(out.count(b'Enter password'), 1)
        self.assertEqual((nested / 'notes.txt').read_bytes(), b'keep')
        for target in [nested / 'notes (1).txt', folder / 'no extension.decrypted']:
            self.assertEqual(target.read_bytes(), b'legacy v3 test\n')
        self.assertEqual((folder / 'spare.KEY').read_bytes(), V3)


class Metadata(Case):
    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux terminal')
    def test_narrow_progress(self):
        import select
        source = self.root / 'sample'
        with source.open('wb') as stream:
            stream.truncate(4 * BLOCK)
        master, slave = self.terminal(columns=12)
        env = dict(os.environ, TERM='xterm', NO_COLOR='1', LC_ALL='C')
        clear = b'\r\x1b[2K'
        with subprocess.Popen([EXE, '--encrypt', *KEY, source], cwd=self.root, env=env,
                              stdin=subprocess.DEVNULL, stdout=slave, stderr=slave) as proc:
            try:
                text = self.read_until(proc, master, clear)
                text += self.read_until(proc, master, clear)
                frame = text.split(clear)[1]
                self.assertTrue(0 < len(frame) < 12, frame)
                self.resize_terminal(slave, 40)
                self.read_until(proc, master, b'Deriving key...')
                deadline = time.monotonic() + 420
                text = b''
                while proc.poll() is None:
                    self.assertLess(time.monotonic(), deadline)
                    if select.select([master], [], [], 0.1)[0]:
                        text += os.read(master, 4096)
                text += self.read_available(master)
                self.assertEqual(proc.returncode, 0, text)
                lines = [part.split(b'\r\n', 1)[0] for part in text.split(clear)
                         if part.startswith(b'Encryption ')]
                self.assertGreaterEqual(len(lines), 2, lines)
                self.assertIn(b'25%', lines[0])
                self.assertIn(b'100%', lines[-1])
                self.assertTrue(all(len(line) < 40 for line in lines), lines)
            finally:
                if proc.poll() is None:
                    proc.kill()

    @unittest.skipUnless(os.name == 'posix', 'POSIX permissions')
    def test_unreadable_output_warning(self):
        source = self.root / 'sample'
        source.write_bytes(b'example')
        encrypted = self.root / 'sample.enc'
        result = subprocess.run([EXE, '--encrypt', *KEY, source], cwd=self.root,
                                umask=0o477, capture_output=True, timeout=420)
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(encrypted.stat().st_mode & 0o777, 0o200)
        self.assertIn(b'without owner read permission', result.stderr)
        encrypted.chmod(0o600)
        target = self.root / 'existing'
        target.write_bytes(b'keep private')
        target.chmod(0o200)
        out = self.call('--decrypt', *KEY, '--overwrite', '--output', target, encrypted)
        self.assertIn(b'without owner read permission', out)
        self.assertEqual(target.stat().st_mode & 0o777, 0o200)
        target.chmod(0o600)
        self.assertEqual(target.read_bytes(), source.read_bytes())

    def test_large_file(self):
        import filecmp
        source = self.root / 'report.bin'
        with source.open('wb') as stream:
            block = bytes(range(256)) * (BLOCK // 256)
            for _ in range(64):
                stream.write(block)
            stream.write(b'extra')
        stamp = 1672531200123456700
        os.utime(source, ns=(stamp, stamp))
        if os.name == 'posix':
            source.chmod(0o400)
        self.call('--encrypt', '--preserve-metadata', *KEY, '--output', 'moved', source)
        moved = self.root / 'moved'
        with moved.open('rb') as stream:
            header = stream.read(50)
        self.assertEqual(header[:8], b'HARDENC\x05')
        self.assertEqual(int.from_bytes(header[14:22], 'big'), source.stat().st_size)
        self.assertEqual(moved.stat().st_size, source.stat().st_size + 79 + len(source.name))
        self.assertIn(b'HardEncDec v5', self.call('--info', moved))
        self.call('--decrypt', '--restore-name', '--unique', *KEY, moved)
        restored = self.root / 'report (1).bin'
        self.assertTrue(filecmp.cmp(source, restored, shallow=False))
        self.assertEqual(restored.stat().st_mtime_ns, source.stat().st_mtime_ns)
        if os.name == 'posix':
            self.assertEqual(restored.stat().st_mode & 0o777, 0o400)
        with moved.open('r+b') as stream:
            stream.seek(50)
            byte = stream.read(1)[0]
            stream.seek(50)
            stream.write(bytes([byte ^ 1]))
        self.assertIn(b'tampered', self.call('--decrypt', *KEY, moved, status=1))
        self.assertFalse((self.root / 'moved.decrypted').exists())
        with moved.open('r+b') as stream:
            stream.truncate(moved.stat().st_size - 1)
        out = self.call('--verify', '--password', moved, status=1)
        self.assertIn(b'length mismatch', out)
        self.assertNotIn(b'Enter password', out)
        self.assertNotIn(b'Deriving key', out)


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux signals')
class Interrupted(Case):
    def test_stop(self):
        import signal
        source = self.root / 'large'
        with source.open('wb') as stream:
            stream.truncate(256 * 1024 * 1024)
        for stage in ('derive', 'stream'):
            with self.subTest(stage=stage), subprocess.Popen(
                    [EXE, '--encrypt', *KEY, source], cwd=self.root, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    for line in proc.stdout:
                        if b'Deriving key' in line:
                            break
                    else:
                        self.fail('Derivation did not start')
                    self.assert_clean()
                    if stage == 'stream':
                        deadline = time.monotonic() + 420
                        while not list(self.root.glob('*.hedtmp')):
                            self.assertIsNone(proc.poll())
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(0.002)
                    else:
                        time.sleep(0.2)  # Exercise cancellation inside the production KDF.
                    proc.send_signal(signal.SIGINT)
                    out, err = proc.communicate(timeout=3)
                    self.assertEqual(proc.returncode, 2, (out, err))
                    self.assertIn(b'Cancelled', err)
                    self.assert_clean()
                    self.assertFalse((self.root / 'large.enc').exists())
                    self.assertEqual(source.stat().st_size, 256 * 1024 * 1024)
                finally:
                    if proc.poll() is None:
                        proc.kill()


if __name__ == '__main__':
    unittest.main(verbosity=2)
