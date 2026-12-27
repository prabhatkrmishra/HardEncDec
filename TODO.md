# HardEncDec work plan

## Phase 1 — File detection and compatibility

- [x] Implement explicit encryption and decryption, independent of filenames, with a v4 writer and v3 compatibility.
- [x] Reread the affected code, hunt for bugs, test renamed files and fix issues.
- [x] Commit the implementation and fixes together.

## Phase 2 — Data protection

- [x] Protect keys, temporary files and destinations, check incomplete I/O and propagate errors.
- [x] Reread the affected code, exercise failure paths and fix issues.
- [x] Commit the implementation and fixes together.

## Phase 3 — User experience

- [x] Support Unicode, custom paths, clear progress, scriptable options and consistent prompts.
- [x] Reread the affected code, exercise the console and CLI and fix issues.
- [x] Commit the implementation and fixes together.

## Phase 4 — Testing and release

- [x] Add v3 and v4 regression tests, CMake and Linux CI support, and update documentation.
- [x] Reread changes, run release checks, fix issues and record platform limits.
- [x] Commit the implementation and fixes together.

All six Linux test groups passed. The x64 cross-build ran key generation, v3 recovery and bidirectional v4 checks under Wine. Native Visual Studio Community and Explorer checks remain with the Windows build.

## Phase 5 — Editing at the CLI prompt

- [x] Add cursor movement and editing for interactive paths and masked passwords.
- [x] Reread the editor, test terminal behavior and fix bugs before refreshing the Linux build.
- [x] Commit the editor, fixes and regression coverage together.

## Phase 6 — Full paths in the terminal

- [x] Show the complete input across terminal rows while keeping passwords masked.
- [x] Reread the display code, test wrapped edits and fix issues before refreshing the Linux build.
- [x] Commit the display and regression fixes together.

# HardEncDec 4.1

## 1 — Verification and safe file processing
- [x] Separate the crypto engine, centralize application version and errors, add verify/info/version, delay scratch creation, check space and file changes, support cancellation and protect secrets.
- [x] Reread changes, test interrupted operations, invalid inputs and key protection, and fix bugs.
- [x] Commit the engine and fixes together.

## 2 — CLI editing, progress and recovery
- [x] Add quoted paths, Tab, Escape, password visibility and optional limits, authenticated name recovery, elapsed time, rates, ETA and summaries. Benchmark chunk sizes.
- [x] Reread changes, exercise the terminal and recovery, and fix bugs.
- [x] Commit the CLI and fixes together.

## 3 — Batches, metadata and release checks
- [x] Handle multiple files and opt-in folders, resolve conflicts, preserve private permissions and add optional timestamp metadata. Expand large-file tests and documentation.
- [x] Reread changes, exercise batch conflicts and compatibility, run regression checks and fix bugs.
- [x] Commit the remaining changes and fixes together.

### 4.1 release notes

- All nine Linux release test groups passed with production key derivation. Quick checks, argument handling for batches and the 32 MiB metadata test also passed under AddressSanitizer and UndefinedBehaviorSanitizer.
- Default encryption stays at v4. Use `--preserve-metadata` to opt into the v5 format. The reader also accepts v3 files.
- The Linux terminal check covered quoted paths, Tab completion, Escape, password masking and a numbered original name when the destination existed.
- A local 128 MiB cached streaming benchmark measured median rates of 955, 1125, 1177, 1188 and 1180 MiB/s with 64, 256, 512, 1024 and 2048 KiB buffers respectively. Five runs per size excluded key derivation and durable flush. Doubling the 512 KiB buffer improved the median by less than 1%, so it stays at 512 KiB.
- The Visual Studio project files passed XML validation. A native Windows build and terminal testing remain with the Windows release.

# Fixes from the archive and video tests

## 1 — Recursive scans and destination access
- [x] Continue past inaccessible paths, report partial results and check destination access before deriving a key.
- [x] Reread the changes, test permission failures and readable siblings, and fix any bugs found.
- [x] Commit the scan and permission changes with their tests.

## 2 — Long filenames and conflict handling
- [x] Fit generated output names to filesystem limits, preserving Unicode, suffixes and conflict numbering.
- [x] Reread the changes, exercise maximum-length names and collisions on real files, and fix any bugs found.
- [x] Commit the naming changes with their tests.

## 3 — Cancellation and early length checks
- [x] Make Ctrl+C responsive during derivation, write only v5 with stored lengths and support known-size checks on older files.
- [x] Reread the changes, test interruption, truncation, compatibility and both original files, fix issues and refresh the Linux build.
- [x] Commit the cancellation and length checks with their tests and release notes.

### 5.0.0 release notes

- All new encryption writes v5. The v3 and v4 readers remain available for recovery. Use `--expected-size` with a known original byte count for early checks on those older files.
- All nine Linux test groups passed. The ZIP and MP4 round trips matched byte for byte, including long-name conflicts. Both media integrity checks passed.
- Ctrl+C during key derivation stopped the CLI in 41.5–55.1 ms in 12 Linux trials. The quick tests, batch argument handling and interruption tests passed under AddressSanitizer and UndefinedBehaviorSanitizer.
- Visual Studio project XML was validated. Windows compilation and console tests remain unverified.

# Fixes from the Linux edge-case tests

## 1 — Cleanup after failed writes
- [x] Handle closed output pipes and file-size limits, check progress writes and add decryption regressions.
- [x] Reread the signal and output paths, test cleanup and destination preservation, and fix any issues.
- [x] Commit the cleanup changes and tests together.

## 2 — Redirected input and output permissions
- [x] Reject editing bytes in redirected passwords and warn about unreadable outputs without loosening permissions.
- [x] Reread input and permission handling, test interactive editing and restrictive masks, and fix any issues.
- [x] Commit the input and permission changes with their tests.

## 3 — Recursive scan boundaries
- [x] Refuse directory links with trailing separators or dots and skip reserved dotfiles in recursive scans.
- [x] Reread traversal and filtering, test real folders and links, run the full Linux suite and media checks, fix issues and refresh the Linux build.
- [x] Commit the scan changes, tests and release notes together.

### 5.0.1 release notes

- Linux now handles closed output pipes and file-size limits through normal write errors. Both decryption failures removed the scratch file and preserved existing destinations in testing.
- Redirected input rejects Backspace and DEL. The CLI warns if the owner lacks read permission after a save. Recursive scans reject linked directory paths and skip exact reserved dotfiles.
- All 30 Linux regression tests and 16 sanitizer reruns passed. The ZIP and MP4 recovered byte for byte with disposable key files and Unicode passwords. The v5 format remains compatible with 5.0.0.
- Native Windows compilation and terminal behavior remain untested.

# CLI review fixes

## 1 — Passwords and redirected output
- [x] Keep typed passwords and editor redraws out of redirected stdout while preserving terminal editing.
- [x] Reread the input and display paths, test masking, reveal and cancellation with mixed streams, and fix any issues.
- [x] Commit the password handling and regression tests together.

## 2 — Terminal capabilities
- [x] Skip cursor controls and animations on terminals without escape sequence support, independently of color preferences.
- [x] Reread the capability checks and their callers, exercise plain and colorless terminals and cancellation, and fix any issues.
- [x] Commit the terminal checks and tests together.

## 3 — Narrow terminal layouts
- [x] Fit progress updates, the spinner and the fallback banner to the available columns.
- [x] Reread the rendering code, test narrow and resized terminals and normal output, and fix any issues.
- [x] Commit the layout changes and tests together.

## 4 — CLI examples
- [x] Correct the password and key examples so recovery uses the matching credentials and keeps existing files.
- [x] Reread the examples against the CLI, run the documented workflows, check recovered data, and fix any issues.
- [x] Commit the corrected examples and verification notes together.

### CLI verification

- All 36 Linux regression tests passed with the production settings. All 17 quick tests also passed under AddressSanitizer and UndefinedBehaviorSanitizer.
- Terminal checks covered redirected passwords, invalid input during reveal, plain and colorless terminals, cancellation and resizing. A separate layout check covered widths from 1 to 128 columns.
- The Bash, typed password, key file, multi-file and recursive examples recovered the original bytes without replacing the input files. The known-size example also passed with a v4 test file.
- The PowerShell example's arguments and line endings passed with the Linux binary. Native Windows and PowerShell remain untested.
