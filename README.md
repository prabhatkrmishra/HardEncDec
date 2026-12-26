# HardEncDec 4

HardEncDec encrypts individual files on Linux and Windows with OpenSSL AES-256-GCM.
It writes **version 4** and reads **versions 3 and 4**. You can rename an encrypted
file, change its extension or move it to a different folder before decrypting it.

## Use the menu

Run `HardEncDec` (on Windows, `HardEncDec.exe`). Choose **1** to generate a
64-character password in a new key file or **2** to process a file. You can also
supply a file as an argument or drop it onto the Windows executable.

- Choose **e** to encrypt, **d** to decrypt or **c** to cancel. Enter accepts the
  capitalized suggestion. The program checks the file header for a hint. Ordinary
  binary data can resemble v3, so you can always choose either operation.
- Accept the suggested destination or type a path. Encryption appends `.enc`.
  Decryption strips one final `.enc` (case insensitive) or appends `.decrypted`
  when the suffix is absent or the basename is literally `.enc`. For example,
  `renamed.bin` becomes `renamed.bin.decrypted`. Use a shorter path if the default
  exceeds a filesystem limit.
- Choose **p** to type a password, **k** for `password.key` in the working directory
  or **f** to select another key file. Password confirmation applies only to
  encryption. Keep a private backup of your key. Generating a new key never
  replaces an existing file.
- V4 displays the original basename after verification. The name cannot direct
  where data gets written. V3 files have no original name to recover.

At any interactive path or password prompt, use Left and Right to move the
cursor. Home and End jump to either end. Ctrl+Left and Ctrl+Right move between
words or path components. Backspace removes the character before the cursor,
and Delete removes the one under it. Enter submits the entire line. Passwords
stay masked during edits.

The input stays in place after success. Encryption leaves the original plaintext
on disk. Keep keys separate from encrypted files. A key file contains a plaintext
password on its first line.

## Command line

These examples use a generated key and decrypt a file after renaming it.

```sh
HardEncDec --generate-key --output personal.key
HardEncDec --encrypt --key-file personal.key "notes.txt"
mv notes.txt.enc backup.bin
HardEncDec --decrypt --key-file personal.key --output recovered.txt backup.bin
```

To type a password, use `HardEncDec --encrypt --password notes.txt` or
`HardEncDec --decrypt --password backup.bin`. The program reads passwords from
standard input. When redirecting input, specify the operation and supply two
matching UTF-8 lines for encryption or one for decryption. Avoid putting passwords
in command arguments. The legacy interactive input filter discarded non-ASCII
characters. If a password typed into an older build fails, use the characters
that the old build actually accepted.

Use `--output PATH` for an explicit destination, `--overwrite` to approve replacing
an existing output and `--` before an input beginning with two hyphens. The
program refuses to replace the input or the active key. With redirected input and
an explicit credential source, existing targets require `--overwrite`. Key
generation rejects that flag. Run `HardEncDec --help` for syntax. Exit codes are
0 for success, 1 for an error and 2 for a cancelled operation.

## File formats

Both formats derive a 32-byte key using PBKDF2-HMAC-SHA256 with 100,000,000
iterations, a fresh 16-byte salt and a separate 12-byte GCM IV. Key derivation
can take several seconds before file progress begins. The program processes data
in 512 KiB chunks and checks the 16-byte GCM tag before publishing plaintext.

### Version 4

All multibyte integers are big-endian. The complete 42-byte header is GCM
additional authenticated data. The encrypted basename and file bytes form a
single ciphertext with one final tag.

| Offset | Bytes | Field |
|---|---:|---|
| 0 | 7 | ASCII `HARDENC` |
| 7 | 1 | Version 4 |
| 8 | 4 | Iteration count, currently only 100,000,000 accepted |
| 12 | 2 | Basename byte length N, 1–4096 |
| 14 | 16 | Salt |
| 30 | 12 | IV |
| 42 | N | Encrypted original basename without directory |
| 42 + N | variable | Encrypted file data, possibly empty |
| end − 16 | 16 | Authentication tag |

### Version 3

The reader accepts the original layout of byte `03`, salt, IV, ciphertext and
tag, with no additional authenticated data. The minimum size is 45 bytes. To
migrate, decrypt with the original credentials and encrypt the result as v4.
Keep the v3 copy until you have verified recovery. For v1/v2 use the matching
older application. Older releases cannot read v4.

## File handling

Choose an output directory you trust. HardEncDec creates a private, randomly
named `*.hedtmp` file beside the target, checks reads, writes and finalization,
and checks file metadata for changes. A new destination cannot replace a file
that appeared during processing. For approved replacements the final metadata
check and rename are separate operations. Avoid concurrent edits or directory
changes. These checks cannot guarantee a snapshot of a live file.

A wrong password or damaged file leaves the destination unchanged. A forced stop
can leave a scratch file containing sensitive data, including unverified plaintext.
Remove abandoned scratch files privately after confirming no operation is running.

## Build and test

Use a C++20 compiler, OpenSSL development files, CMake 3.20+ and Python 3.9+
for testing. On Ubuntu install `build-essential libssl-dev cmake python3`.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure -j 2
```

The Linux executable is `build/HardEncDec`. For a direct Linux build use
`mkdir -p build` followed by
`g++ -std=c++20 -Wall -Wextra -O2 HardEncDec/*.cpp -lcrypto -o build/HardEncDec`.

For Windows x64 with Visual Studio 2022 and vcpkg, use PowerShell with
`VCPKG_ROOT` set to your vcpkg directory.

```powershell
vcpkg install openssl:x64-windows
cmake -S . -B build -A x64 "-DCMAKE_TOOLCHAIN_FILE=$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config Release
ctest --test-dir build -C Release -j 2 --output-on-failure
```

Alternatively open `HardEncDec.sln`. The MSBuild project expects static
`libcrypto_static.lib` under `$(OpenSSLRoot)\lib\VC\$(OpenSSLArch)\MT` (or
`MTd` for Debug). Defaults are `C:\OpenSSL-Win64` and `x64`, or
`C:\OpenSSL-Win32` and `x86`. Override these properties for your installation.

For a quick check add `-R Quick` to the CTest command. The full suite uses
production derivation settings and can take several minutes. It includes a v3
fixture from commit `00abefe`, renamed files, Unicode, empty and chunk-boundary
sizes, wrong credentials, modified data, and changes during processing. Use
`-DBUILD_TESTING=OFF` to build without Python.
