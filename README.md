# HardEncDec 5.0.1

HardEncDec encrypts files on Linux and Windows with OpenSSL AES-256-GCM.
**Every new encryption uses v5** in the menu, command line and batch mode.
It reads v3, v4 and v5. You can rename an encrypted file, change its extension
or move it to a different folder before decrypting it. HardEncDec 4.1 and later
can open v5 files. Keep a compatible reader with your backups.

## Use the menu

Run `HardEncDec` (on Windows, `HardEncDec.exe`). Choose **1** to generate a
64-character password in a new key file or **2** to process a file. You can also
supply one or more file paths or drop files onto the Windows executable.

- Choose **e** to encrypt, **d** to decrypt, **v** to verify, **i** to inspect
  or **c** to cancel. Enter accepts the capitalized suggestion. The program
  checks the file header for a hint. Ordinary binary data can resemble v3, so
  you can always choose either operation.
- Accept the suggested destination or type a path. Encryption appends `.enc`.
  Decryption strips one final `.enc` (case insensitive) or appends `.decrypted`
  when the suffix is absent or the basename is literally `.enc`. For example,
  `renamed.bin` becomes `renamed.bin.decrypted`. If a generated name would
  exceed the filesystem limit, HardEncDec shortens the stem and numbers any
  conflicts, even with `--overwrite`. Explicit output names must fit as entered.
- Choose **p** to type a password, **k** for `password.key` in the working directory
  or **f** to select another key file. Password confirmation applies only to
  encryption. Keep a private backup of your key. Generating a new key never
  replaces an existing file.
- V4 and v5 display the original basename after verification. When you accept
  the suggested output, interactive decryption can offer to restore the original
  name in the same folder. V3 has no stored name.

At any interactive path or password prompt, use Left and Right to move the
cursor. Home and End jump to either end. Ctrl+Left and Ctrl+Right move between
words or path components. Backspace removes the character before the cursor,
and Delete removes the one under it. Enter submits the entire line. Escape
cancels the prompt. Paths accept matching single or double quotes. Tab cycles
through matching paths. Passwords start masked on each prompt. Ctrl+R shows or
hides the current password. Redirecting stdout disables the live editor display
and Ctrl+R. Only reveal passwords in a private terminal, since terminal recorders
may retain displayed text.

The input stays in place after success. Encryption leaves the original plaintext
on disk. Keep keys separate from encrypted files. A key file contains a plaintext
password on its first line.

## Command line

### Options reference

| Option | Purpose | Constraints |
|---|---|---|
| `--encrypt` | Encrypt input file(s) to v5 format | One operation per command |
| `--decrypt` | Decrypt v3, v4, or v5 file(s) | One operation per command |
| `--verify` | Authenticate file(s) without writing output | Rejects `--output`, `--overwrite`, `--unique` |
| `--info` | Inspect **unverified** header metadata | Rejects credentials, `--output`, `--overwrite`, `--unique` |
| `--generate-key` | Generate a random 64-character key file | Only `--output` may accompany it (default: `password.key`) |
| `--output PATH` | Explicit output file path | Single input or `--generate-key` only; disallowed in batch mode |
| `--key-file PATH` | Read password from the first line of a key file | Conflicts with `--password` and `--info` |
| `--password` | Read password from standard input | Conflicts with `--key-file` and `--info` |
| `--overwrite` | Allow replacing an existing output file | Single input only; conflicts with `--unique` and `--restore-name` |
| `--unique` | Number conflicting output names (e.g. `report (1).txt`) | Needs writable destination; conflicts with `--overwrite` |
| `--restore-name` | Restore authenticated v4/v5 basename in input's folder | Requires `--decrypt`; rejects `--output`, `--overwrite`, and v3 |
| `--recursive` | Traverse directories (skips links, `.key`, `.hedtmp`) | Requires an explicit operation; rejects `--output`, `--overwrite` |
| `--expected-size BYTES` | Check original plaintext byte count (nonnegative integer) | Single non-recursive `--decrypt`, `--verify`, or `--info` input |
| `--max-password-bytes N` | Reject UTF-8 passwords longer than `N` bytes | Requires `--password` and a positive limit up to `INT_MAX` |
| `--preserve-metadata` | Compatibility flag (v5 always stores metadata) | Allowed only with `--encrypt` |
| `--` | Treat all remaining arguments as literal file paths | Use before filenames starting with `--` |
| `--version` | Print version and exit | Standalone flag |
| `--help` | Show grouped usage and exit | Standalone flag |

Exit codes are `0` for success, `1` for an error (or partial batch), and `2`
for a cancelled operation. Interactive terminals show ANSI colors, section
rules, a derivation spinner, and a width-aware progress bar (falling back to
ASCII when UTF-8 is unavailable). Set `NO_COLOR=1` to turn off colors while keeping
live updates. With `TERM=dumb`, the CLI skips ANSI controls and animations, prints
progress only at completion and hides password input even if you press Ctrl+R.
Piped and redirected output stays plain.

### Single-file examples

Start each workflow in a fresh folder containing `notes.txt`. Encryption leaves
the original in place. With `--unique`, decryption saves a second copy as
`notes (1).txt` if `notes.txt` already exists.

#### Using a key file

Keep `personal.key` for verification and recovery, even after renaming the
encrypted file. To use the default key name, run `HardEncDec --generate-key`
and use `--key-file password.key` in the remaining commands.

```sh
HardEncDec --generate-key --output personal.key
HardEncDec --encrypt --key-file personal.key "notes.txt"
mv notes.txt.enc backup.bin
HardEncDec --info backup.bin
HardEncDec --verify --key-file personal.key backup.bin
HardEncDec --decrypt --key-file personal.key --output recovered.txt backup.bin

# Restore the original name and number any conflict
HardEncDec --decrypt --key-file personal.key --restore-name --unique backup.bin
```

#### Using a typed password

Enter the same password for both commands. The optional byte limit counts UTF-8
bytes and applies to the command that sets it.

```sh
HardEncDec --encrypt --password --max-password-bytes 128 notes.txt
HardEncDec --decrypt --password --unique notes.txt.enc
```

### Other options

These are independent examples. Substitute your own file paths, key and known
original byte count where needed.

```sh
# Compatibility flag (v5 always stores modification time and owner r/w flags)
HardEncDec --encrypt --preserve-metadata --key-file personal.key notes.txt

# Replace out.enc only if you intend to discard its previous contents
HardEncDec --encrypt --key-file personal.key --output out.enc --overwrite notes.txt
# Keep existing encrypted files and number the new one
HardEncDec --encrypt --key-file personal.key --unique notes.txt

# For an older backup, substitute its known plaintext size and matching key
HardEncDec --info --expected-size 12345 legacy.bin
HardEncDec --verify --expected-size 12345 --key-file personal.key legacy.bin
HardEncDec --decrypt --expected-size 12345 --key-file personal.key --unique legacy.bin

# Filenames starting with two hyphens
HardEncDec --encrypt --password -- --notes.txt

# Prompt interactively for each action on a supplied file
HardEncDec notes.txt

# Version and help
HardEncDec --version
HardEncDec --help
```

### Redirected password input (scripts)

When redirecting stdin with `--password`, specify the operation. Supply two
matching UTF-8 lines for `--encrypt` and one line for `--decrypt` or `--verify`.
Try either example with a fresh `notes.txt` and no existing `notes.txt.enc`.
The sample password is for testing only. Avoid typing real passwords into
commands that your shell may save in its history.

```sh
# Bash / Linux / macOS
printf 'my-pass\nmy-pass\n' | HardEncDec --encrypt --password notes.txt
printf 'my-pass\n' | HardEncDec --verify --password notes.txt.enc
printf 'my-pass\n' | HardEncDec --decrypt --password --unique notes.txt.enc
```

```powershell
# PowerShell (Windows)
"my-pass`nmy-pass" | .\HardEncDec.exe --encrypt --password notes.txt
"my-pass" | .\HardEncDec.exe --verify --password notes.txt.enc
"my-pass" | .\HardEncDec.exe --decrypt --password --unique notes.txt.enc
```

`--info` reads the **unverified** header without a password. `--verify`
authenticates the entire file without writing plaintext or creating scratch
files.

V5 checks the stored payload length before asking for a password. V3 and v4
have no stored length, so use `--expected-size` with the original plaintext
byte count from a trusted record when available. A matching size alone cannot
detect changes to the contents; older files still need full verification to
detect some truncations.

Redirected input rejects Backspace and DEL bytes; editing keys work only at
interactive prompts. Avoid putting passwords in command arguments. The legacy
interactive input filter discarded non-ASCII characters. If a password typed
into an older build fails, use the characters that the old build actually
accepted.

The program protects both the input and the active key from replacement and
refuses to encrypt a file with itself as the key. With redirected input and an
explicit credential source, replacing an existing target requires `--overwrite`.
Explicit output names must fit the filesystem limit as entered.
`--restore-name` rejects unsafe names, existing files, `--overwrite`, and
explicit `--output` paths (combine it with `--unique` to number conflicts).

## Multiple files and folders

Pass multiple paths to process files together. Add `--recursive` and specify an
operation to include folders. With `--encrypt`, `--decrypt` or `--verify`, the CLI
uses one key file or asks for the password once per batch. Only encryption
requires confirmation. Inspection with `--info` needs no credentials.

```sh
# Multiple files with the same typed password
HardEncDec --encrypt --password a.txt b.pdf "my notes.docx"
HardEncDec --decrypt --password a.txt.enc b.pdf.enc "my notes.docx.enc"

# Multiple files with the same key file
HardEncDec --encrypt --key-file personal.key a.txt b.txt

# Start with plaintext files in backups and use the same password throughout
HardEncDec --encrypt --password --recursive backups
HardEncDec --verify --recursive --password backups
HardEncDec --info --recursive backups
HardEncDec --decrypt --recursive --restore-name --password backups

# Mix folders and individual files
HardEncDec --encrypt --password --recursive folder1 folder2 extra.txt

# Scripted batch encryption (password read once for the whole batch)
printf 'my-pass\nmy-pass\n' | HardEncDec --encrypt --password file1.txt file2.txt

# Ask what to do separately for each supplied file
HardEncDec a.txt b.txt
```

Files are processed one at a time. After the initial scan, a per-file error
is reported and the remaining files can still succeed. Missing or changed
inputs are rejected.
A changed batch key or failed password confirmation stops processing.
Cancelling stops the batch and keeps completed outputs.
Batch writes always number conflicts and reject `--output` and `--overwrite`.
Without an explicit operation, choose what to do for each supplied file.

Folders require `--recursive` and an explicit operation. The program lists files
before writing and skips symbolic links and the active key. A supplied directory
path cannot pass through a symbolic link, even with a trailing slash or `/.`.
The scan also skips names ending in `.key` or `.hedtmp` regardless of case,
including those exact dotfiles.
A scan error names the inaccessible file or folder. HardEncDec continues
with readable entries and returns status 1 for a partial batch.
Recursive encryption skips files that look encrypted. Recursive decryption,
verification and inspection select only files that look encrypted. The header
hint can misclassify data, especially v3, which has a one-byte marker. Pass
individual file paths to bypass this filter. Use ordinary `--decrypt` for v3
files since `--restore-name` requires a stored name.

## File formats

All three formats derive a 32-byte key using PBKDF2-HMAC-SHA256 with 100,000,000
iterations, a fresh 16-byte salt and a separate 12-byte GCM IV. Key derivation
turns your password into the encryption key and can take several seconds.
Interactive progress shows elapsed derivation time, speed and estimated time
remaining. The summary separates key derivation from file processing. The program
processes data in 512 KiB chunks and checks the 16-byte GCM tag before
publishing plaintext.

### Version 4 (read only)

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

### Version 5

V5 always stores the modification time and owner read/write flags.
Existing commands using `--encrypt --preserve-metadata` continue to work.
Decryption applies the authenticated metadata automatically. Linux restores
only private owner read/write permissions, subject to the creation mask and
any existing destination restrictions. If the resulting permissions leave the
owner without read access, HardEncDec keeps those permissions and prints a
warning to standard error. This also applies to new keys and encrypted files.
Windows restores the time at filesystem precision and retains a private access
control list. HardEncDec does not copy ownership, executable bits or ACLs.

The v5 header uses version byte 5 and inserts the 8-byte big-endian payload
size at offset 14 before the salt. The 50-byte header is authenticated. Sizes
that disagree with the file length are rejected before key derivation. V3 and
v4 lack an explicit payload length, so some truncations require full verification.
V5 encrypts 13 bytes before the basename in the same GCM stream. These hold
signed Unix modification seconds (8 bytes), nanoseconds (4 bytes) and owner
read/write flags (1 byte, read = 0x04 and write = 0x02). The tag covers the metadata,
basename, contents and header.

### Version 3 (read only)

The reader accepts the original layout of byte `03`, salt, IV, ciphertext and
tag, with no additional authenticated data. The minimum size is 45 bytes. To
migrate, decrypt with the original credentials and encrypt the result as v5.
Keep the v3 copy until you have verified recovery. For v1/v2 use the matching
older application. Releases before 4.0 cannot read v4.

## File handling

Choose an output directory you trust. HardEncDec checks directory write access and
free space without creating a test file. It rechecks these conditions, the input,
key and destination after derivation. Only then does it
create a private, randomly named `*.hedtmp` file beside the target. It checks
reads, writes and finalization and looks for file changes before publishing.
A new destination cannot replace a file that appeared during processing.
For approved replacements the final metadata check and rename are separate
operations. Avoid concurrent edits or directory changes. These checks cannot
guarantee a snapshot of a live file.

A wrong password or damaged file leaves the destination unchanged. During key
derivation, Ctrl+C exits the CLI with status 2, including when launched from the
menu. It stops the OpenSSL worker before any scratch file is created. During
streaming, Ctrl+C cancels the operation and removes its scratch file.
On Linux, a closed progress pipe or a file-size limit produces a write error.
If the error occurs before publication, the CLI removes its scratch file and
leaves the destination unchanged. A failed summary after publication cannot
undo a completed write.
An unhandled stop such as a power failure can leave a scratch file containing
sensitive data, including unverified plaintext.
HardEncDec warns about existing scratch files before writing.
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
`g++ -std=c++20 -Wall -Wextra -O2 -pthread HardEncDec/*.cpp -lcrypto -o build/HardEncDec`.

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
`MTd` for Debug). Defaults are `C:\Program Files\OpenSSL-Win64` and `x64`, or
`C:\Program Files (x86)\OpenSSL-Win32` and `x86`. Override these properties for your installation.

For a quick check add `-R Quick` to the CTest command. The full suite uses
production derivation settings and can take several minutes. It includes v3,
v4 and v5 fixtures, length checks, permission masks, recursive scans, redirected
passwords, maximum-length filenames, Unicode, empty and chunk-boundary sizes,
wrong credentials, modified data, changes during processing, batch conflicts
and a 32 MiB metadata round trip. Linux tests also check cleanup after Ctrl+C,
a closed progress pipe and a file-size limit. Use
`-DBUILD_TESTING=OFF` to build without Python.
