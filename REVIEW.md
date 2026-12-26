# HardEncDec bug report and implementation plan

Reviewed commit `00abefe` on 26 December 2026. This is a historical baseline. Source references and results describe that commit. The subsequent request for a v4 writer supersedes the original version recommendation. See [the work plan](TODO.md).

## Decision for renamed files

**Keep version 3 and let users decrypt any readable file by content, regardless of its name.** A file encrypted with this version already contains everything the program needs apart from the password or key file. No migration or re-encryption is needed.

### Current behavior

[`processFile`](HardEncDec/HardEncDec.cpp#L529) uses the suffix to select the operation. If a file looks encrypted but lacks the expected suffix, it tells the user to rename it and returns. The menu, file argument and drag-and-drop path share this code.

I encrypted a 524,304-byte sample, renamed the same encrypted file three times and reused the same key. The sample crosses the 512 KiB buffer boundary.

| Name supplied | Current result | Proposed result with Decrypt selected |
|---|---|---|
| `renamed.bin` | Refused before asking for a key | Recover identical bytes to `renamed.bin.decrypted` |
| `noextension` | Refused before asking for a key | Recover identical bytes to `noextension.decrypted` |
| `renamed.ENC` | Decrypted, byte comparison passed | Keep writing to `renamed` |

Version 3 stores a version byte, salt, IV, ciphertext and tag. **It cannot restore a lost original filename or extension.** Offer a destination path so the user can choose the name. A future format could optionally store the original basename as encrypted metadata.

### Proposed behavior

1. Offer **Encrypt**, **Decrypt** and **Cancel** for every file. In the menu and on drop, suggest Decrypt for inputs at least 45 bytes long starting with `0x03`. This is only a hint. A plain binary can match it. For other inputs, offer Encrypt and keep Decrypt available. Provide `--decrypt`, `--encrypt` and `--output` for explicit CLI use.
2. For Decrypt, check the size and version on the open input stream. Report unreadable, truncated or unsupported files before asking for a credential where possible. Preserve v3's exact key derivation and verification. Never retry a failed decryption as encryption. Make the destination available only after successful verification, as required by [OpenSSL's authenticated decryption guidance](https://docs.openssl.org/3.5/man3/EVP_EncryptInit/#aead-interface).
3. Use the suffix only to suggest a destination. Strip one case-insensitive `.enc` from the basename when the result is valid. Otherwise append `.decrypted`. For a literal `.enc`, suggest `.enc.decrypted`. For invalid or overlong names request a different path. Reject destinations that refer to the input or active key file. Require consent before replacing an existing file.
4. Keep `--encrypt` available for arbitrary plaintext, including files named `*.enc`. Warn about possible double encryption when the input resembles v3. Never perform a second operation implicitly.

## Reproduced bugs

High priority covers data loss, exposure of private data and the requested decryption behavior. Medium covers incorrect status or paths. Low covers display and documentation.

| Priority | Finding and evidence | Recommended fix |
|---|---|---|
| High | **Renamed files cannot be decrypted directly.** The two failed cases above stop at [the suffix check](HardEncDec/HardEncDec.cpp#L530). | Use the proposed shared operation selection. |
| High | **Generating a key silently replaces the old one.** Menu option 1 replaced an existing test key without asking. If that was the only copy, older files may become unreadable. [Key writer](HardEncDec/EncDecUtils.cpp#L55) | Default to creating a new file exclusively. Offer a new path if occupied. Check write and close errors before reporting success. |
| High | **Partial encryption can report success.** I shortened a disposable 10,000-byte input to 4 bytes after size measurement. The program printed `4/10000`, reported success and committed a 49-byte file. [Read loop](HardEncDec/HardEncDec.cpp#L311) | Check seek and read errors, require clean end-of-file and the expected byte count, and discard partial output. A length check alone cannot detect same-size edits. |
| High | **An unexpected destination can be overwritten.** I created the destination after [the prompt check](HardEncDec/EncDecUtils.cpp#L260) but before [commit](HardEncDec/HardEncDec.cpp#L244). The program replaced it without asking. | Use an atomic operation that fails if the destination exists when replacement was not approved. If an approved target changes, stop and ask again. |
| High | **Output permissions can broaden.** On Linux with umask `022`, successful decryption replaced an owner-only `0600` file with a `0644` file. Other users with directory access could read it. [Temporary output](HardEncDec/HardEncDec.cpp#L203) | Create private scratch files from the start. Keep final plaintext private by default and avoid broadening existing access. Test Windows permissions separately. |
| Medium | **Ordinary files can be misclassified.** A 45-byte plain file starting with `0x03` was declared encrypted. A plain `plain.enc` was forced down the decryption path. [Detection helpers](HardEncDec/EncDecUtils.cpp#L109) | Rename the probe to reflect uncertainty and allow either operation. Only a successful verification confirms decryption. |
| Medium | **Failures return exit code 0.** Missing input, an invalid file and a wrong key all returned success to the shell. [Error handling](HardEncDec/HardEncDec.cpp#L605) | Return an operation result through `processFile` to `main`. Reserve zero for success. Send diagnostics to stderr and skip pauses in scripted use. |
| Medium | **Input silently drops non-ASCII characters.** With piped menu input, `touché` became `touch`. The same [input filter](HardEncDec/EncDecUtils.cpp#L242) handles passwords. | Support native paths and UTF-8 input. Reject unsupported characters visibly. Document compatibility for old passwords entered through the ASCII filter. |
| Medium | **Long valid filenames can fail.** A 230-character basename fit with `.enc`, but appending the [scratch suffix](HardEncDec/HardEncDec.cpp#L192) exceeded the filesystem limit. | Use a short independent random basename in the destination directory. |
| Low | **Backspace leaves stale text on screen.** Typing `abc`, Backspace, then `d` displayed `abcd` but submitted `abd`. [Editing logic](HardEncDec/EncDecUtils.cpp#L234) | Erase the displayed character for unmasked input too. |

## Additional findings from source review

- **Protect transient data.** [Decryption writes chunks](HardEncDec/HardEncDec.cpp#L425) to the scratch file before verifying the tag. A hard stop can leave sensitive data behind. The current code checks whether a name exists and opens it separately. Use exclusive creation with owner-only access for scratch and key files, such as [Linux open with O_CREAT and O_EXCL](https://man7.org/linux/man-pages/man2/open.2.html) and mode `0600`. Keep the handle open while writing. Use the corresponding restricted Windows creation policy. Handle permission failures and document possible sensitive leftovers.
- **Make the key location explicit.** [Key loading](HardEncDec/HardEncDec.cpp#L573) uses the working directory. Show the resolved path and allow an alternate key file so a move or different launch directory does not accidentally select a different key.
- **Make waiting understandable.** The sample took about 13 seconds to encrypt and 15 seconds to decrypt on this machine. Show “Deriving key” before the progress bar, then “Verifying” before announcing decryption success. Keep the v3 parameters unchanged. Ask for confirmation only when creating a password.
- **Fix the build instructions and targets.** The [Linux command](README.md#L74) names its output `HardEncDec`, which is already a directory at the repository root. Use `mkdir -p build` and `-o build/HardEncDec`. Both [Win32 configurations](HardEncDec/HardEncDec.vcxproj#L76) reference x64 libraries. Configure per-architecture dependencies or remove unsupported targets.
- **Plan future compatibility separately.** If a new version is needed, keep the v3 reader and add a distinct multi-byte format identifier, version and bounded, authenticated parameters. Treat the identifier as a recognition hint. The current [compatibility note](README.md#L52) overstates the impact of a version change because a new reader can retain historical parameter sets. No new format is required for renames.

## Implementation order and release checks

1. **Capture the current behavior.** Add a disposable v3 fixture and comparison tests. Preserve the working wrong-key behavior. In my test the existing destination stayed byte-identical and the scratch file was removed.
2. **Separate operation selection from naming.** Update `processFile`, `main`, the probe and output helpers in `EncDecUtils.cpp`, and their declarations. Share one decision path across menu, drag-and-drop and CLI. Update the README examples.
3. **Guard against data loss.** Address key creation, scratch access, destination conflicts, incomplete reads and failure status before shipping. Exercise these fixes independently of the naming change.
4. **Finish cross-platform checks.** Test on Linux and Windows x64, including native console input and Explorer drag-and-drop. Follow with input editing, progress and build cleanup.

| Release check | Required outcome |
|---|---|
| Rename an existing v3 file to `a.bin`, `a`, `.enc`, `report.pdf`, `A.ENC`, and names with spaces or Unicode. Move it to another folder. | With the same credential, every result matches the original bytes. The encrypted input is unchanged. Test both typed passwords and key files. |
| Round-trip 0, 1, 524287, 524288 and 524289 bytes. Include ordinary files starting with `0x03` and plaintext named `*.enc`. | Explicit Encrypt works for all. A 45-byte encrypted empty file decrypts to zero bytes. |
| Supply a wrong credential, a damaged tag, truncated input or an unsupported version. | No published plaintext, no automatic encryption, no stale scratch file on handled errors, existing destination unchanged and CLI status nonzero. |
| Test an existing key, input/output aliases, a late destination, a shrinking input, an I/O failure and a long name. | No unapproved overwrite, no false success, private output permissions and a clear recovery message. |

**Scope.** I built the unchanged C++20 sources with GCC 15.2, `-O2 -Wall -Wextra` and OpenSSL 4.0.3 on Linux. Runtime tests used temporary files and piped input. Windows, native terminal behavior and the proposed release checks were outside the completed run. The review focused on functional behavior. A full security audit was outside its scope.
