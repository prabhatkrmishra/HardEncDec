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
- [ ] Add quoted paths, Tab, Escape, password visibility and optional limits, authenticated name recovery, elapsed time, rates, ETA and summaries. Benchmark chunk sizes.
- [ ] Reread changes, exercise the terminal and recovery, and fix bugs.
- [ ] Commit the CLI and fixes together.

## 3 — Batches, metadata and release checks
- [ ] Handle multiple files and opt-in folders, resolve conflicts, preserve private permissions and add optional timestamp metadata. Expand large-file tests and documentation.
- [ ] Reread changes, exercise batch conflicts and compatibility, run regression checks and fix bugs.
- [ ] Commit the remaining changes and fixes together.
