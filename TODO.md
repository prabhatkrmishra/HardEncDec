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

- [ ] Add v3 and v4 regression tests, cross-platform build and CI support, and update documentation.
- [ ] Reread changes, run release checks, fix issues and record platform limits.
- [ ] Commit the implementation and fixes together.
