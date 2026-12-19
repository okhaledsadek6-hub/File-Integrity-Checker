# File Integrity Checker (Project 68)

A systems tool written in C that hashes every file in a directory tree with
SHA-256, saves the result as a **manifest**, and later **verifies** the tree
against it, reporting files that were **modified**, **added** or **removed**.

It ships as three parts that share one core library:

| Part | Binary | Purpose |
|------|--------|---------|
| Core library | `src/sha256.c`, `src/fic.c` | SHA-256, directory scan, manifest I/O, diffing |
| Command line | `build/fic` | `init`, `verify`, `hash` |
| GUI | `build/fic-gui` | Local web GUI (small C HTTP server + HTML page) that calls the same library |

No third-party libraries. SHA-256 is implemented from scratch (FIPS 180-4) and
checked against NIST test vectors and against `sha256sum`.

## Prerequisites

- **Linux / macOS / WSL:** `gcc` or `clang`, and `make`
- **Windows:** Visual Studio (any edition with the C++ tools) **or** MinGW-w64 (e.g. the single-zip `w64devkit`) — see "Building on Windows" below
- A web browser for the GUI
- For the automated tests only: a POSIX `sh`, `sha256sum`, `curl` (Linux/WSL; GUI tests are skipped without curl)

## Build

```sh
make          # builds build/fic and build/fic-gui
make test     # unit tests + end-to-end tests (CLI and GUI API)
make asan     # rebuild with AddressSanitizer/UBSan and run all tests
make clean
```

## Using VS Code

The folder ships with a ready `.vscode/` configuration (build, run, debug, IntelliSense).

1. Install **VS Code** and its **C/C++** extension (it is offered automatically when you open the folder).
2. Install a compiler:
   - **Windows (recommended): WSL.** Run `wsl --install` in PowerShell, install the VS Code **WSL** extension,
     unpack the project inside Ubuntu, run `code .` there, and in the Ubuntu terminal run
     `sudo apt install build-essential unzip curl`. VS Code then works exactly like on Linux.
   - **Windows (native):** install *Visual Studio Build Tools* with "Desktop development with C++".
   - **Linux / macOS:** `gcc` or `clang` and `make` (`sudo apt install build-essential`).
3. **File -> Open Folder...** and choose the project folder (the one containing `Makefile`).
4. Press **Ctrl+Shift+B** to build. Other tasks: **Terminal -> Run Task...**

| Task | What it does |
|------|--------------|
| `Build` (Ctrl+Shift+B) | compile `fic` and `fic-gui` |
| `Run demo` | create a sample folder, record it, change it, verify it |
| `Run GUI` | start the GUI server; open http://127.0.0.1:8080 (Ctrl+C in its terminal stops it) |
| `Run tests` | run all tests (Linux / WSL / macOS) |
| `Clean` | delete build output |

**Debugging:** open `src/fic.c`, click left of a line number to set a breakpoint, press **F5**, choose
*Debug fic (init / verify)* and answer the three prompts (command, directory, manifest; the defaults
work with the `demo` folder that `Run demo` creates). *Debug fic-gui (server)* debugs the GUI server.
The debugger uses a separate `build-debug/` folder so your normal build is untouched.


All operating-system calls live in `src/platform.c`; the rest is portable C.

**Visual Studio (compiler):** run the script below from any terminal (it locates the
compiler itself; if you prefer, use *Start -> "x64 Native Tools Command Prompt for VS"*):

```bat
build_msvc.bat
build\fic.exe init C:\Users\me\Documents -m docs.manifest
build\fic.exe verify C:\Users\me\Documents -m docs.manifest
build\fic-gui.exe          &REM then open http://127.0.0.1:8080/
```

**MinGW-w64 / w64devkit:** from its shell run `make` (produces `build\fic.exe` and `build\fic-gui.exe`).

**Windows notes / limitations:** Windows support uses Win32 wide-character APIs for file/directory operations (UTF-8 paths are converted to UTF-16), so Unicode names (including Arabic) are supported. Junctions and symlinks are ignored (like symlinks on Linux). `make test` needs a POSIX shell, so the automated Linux/WSL suite is run with `make test`; on native Windows use `scripts\test_windows.ps1` for a smoke test (init/verify/modify/add/remove/tampered manifest/Arabic filename).

## Command-line usage

```sh
# 1. Record the current state of a directory
build/fic init  ~/project -m project.manifest

# 2. Later: check it
build/fic verify ~/project -m project.manifest
```

Example output after editing `a.txt`, deleting `b.txt` and adding `c.txt`:

```
MODIFIED  a.txt
            old: 5891b5b522d5df08...  (6 bytes)
            new: b3213dade7d49f71...  (7 bytes)
ADDED     c.txt
REMOVED   b.txt

Summary: 0 unchanged, 1 modified, 1 added, 1 removed, 0 unreadable
Result: DIFFERENCES FOUND
```

| Command | Description |
|---------|-------------|
| `fic init <dir>` | Hash all regular files under `<dir>` and write the manifest |
| `fic verify <dir>` | Compare `<dir>` with the manifest |
| `fic hash <file>...` | Print SHA-256 of files, same format as `sha256sum` |

| Option | Meaning |
|--------|---------|
| `-m, --manifest FILE` | Manifest path (default `fic.manifest` in the current directory) |
| `-f, --force` | `init`: overwrite an existing manifest (refused otherwise) |
| `-j, --json` | JSON output for `init` / `verify` (for scripts) |
| `-p, --progress` | Progress counter on stderr |
| `-q, --quiet` | `verify`: no output, only the exit status |

**Exit status:** `0` OK / no differences, `1` differences found (including
files that could not be read, since they cannot be confirmed intact), `2` usage
error or operation failed (bad directory, corrupt manifest, ...).
`init` also returns `2` if some files were unreadable, because the manifest is
then incomplete (it is still written for the readable files).

## GUI usage

```sh
build/fic-gui              # then open http://127.0.0.1:8080/
build/fic-gui --port 9000  # different port
```

1. Enter the **directory** and the **manifest** path (or click **Browse...** to pick a folder).
2. **Create manifest** records the directory (tick *overwrite* to replace an existing manifest).
3. **Verify** compares it and shows counts plus tables of modified / added / removed / unreadable files.

The GUI validates empty fields, shows a live progress indicator (files hashed and current file path) while hashing, and
displays clear errors (missing directory, corrupt manifest, server stopped).
It calls `fic_init()` / `fic_verify()` — the same functions as the CLI. Modified/added/removed tables include hashes and sizes for evidence.

**Security notes.** The server listens on `127.0.0.1` only, rejects requests
whose `Host` header is not loopback (DNS rebinding), requires an `X-FIC` header
on POSTs (cross-site request forgery), and limits request size. It can read any
file your user can, so do not expose it to other machines. All filenames are
inserted into the page with `textContent`, never as HTML.

## Manifest format

Plain text, one file per line, sorted by path:

```
# fic-manifest v1
<sha256>\t<size>\t<mtime>\t<path>
...
#sum\t<sha256 of everything above this line>
```

- Paths are relative to the checked directory and escaped (`\\`, `\n`, `\t`, `\r`), so any legal filename round-trips.
- The `#sum` line detects a manifest that was **edited or truncated**; verification refuses it with a clear error.
- On load, absolute paths, `..` components, duplicates and malformed fields are rejected even if the checksum is valid.
- The manifest is written to a temporary file, `fsync`ed, then `rename`d, so a crash never leaves a half-written manifest.

## Design notes

- **Streaming hash:** files are read in 64 KiB chunks, so memory use does not depend on file size.
- **Safe opening:** `open(O_NOFOLLOW|O_NONBLOCK)` and an `fstat` re-check, so a file swapped for a symlink or FIFO mid-scan cannot hang or mislead the scan.
- **What is hashed:** regular files only. Symlinks, FIFOs, sockets and devices are ignored (and counted in the summary). Symlinks are *not* followed, which also avoids cycles.
- **Diffing:** both lists are sorted by path and compared with one linear merge pass: `O(n log n)`.
- **Modified means content changed.** Only the hash decides; a changed mtime alone is not reported. A rename appears as one removed + one added file.
- **The manifest file is excluded** when it lives inside the checked directory.
- **Unreadable files/directories** are reported as such, never silently as "removed".
- **Errors:** every allocation, `open`, `read`, `write`, `rename` is checked and reported with a message.

## Project layout

```
src/sha256.[ch]     SHA-256
src/fic.[ch]        scan, manifest, diff, reporting (shared library code)
src/platform.[ch]   the only OS-specific code (POSIX and Windows)
src/main.c          CLI
src/gui_server.c    GUI HTTP server
web/index.html      GUI page (embedded into fic-gui at build time)
tools/embed.c       build helper: embeds the HTML as a C array
tests/              test_sha256.c (unit), run_tests.sh (end-to-end)
Makefile            (Linux/macOS/MinGW; also: make debug, make test, make asan)
build_msvc.bat      (Visual Studio compiler; "build_msvc.bat debug" for a debug build)
.vscode/            VS Code tasks, debugger launch configs, IntelliSense settings
scripts/            demo.sh / demo.bat
```

## Tests

`make test` runs about 110 checks: NIST SHA-256 vectors and incremental-vs-one-shot
hashing; agreement with `sha256sum`; clean/modified/added/removed/renamed/
touched-only cases; a single flipped byte in a 3 MB file; empty files and
directories; awkward filenames (spaces, tabs, newlines, backslashes, Unicode,
terminal escape codes); symlinks and FIFOs; manifest inside the checked tree;
every error path (missing directory/manifest, truncated, edited, garbage,
traversal, duplicate and malformed manifests, bad options); JSON output; the
GUI API including CSRF, Host, 404/405 and oversized-request handling; and
unreadable files/directories (these run only when not root — run `make test`
as a normal user to include them).

## Known limitations

- Detects changes, but cannot tell *who* changed a file or restore it.
- The manifest only protects itself against accidental or naive edits. Someone who
  can modify both the files and the manifest can regenerate a valid `#sum`; store
  the manifest somewhere read-only or off the machine (or sign it) for real tamper-resistance.
- Metadata (permissions, owner) is not tracked, only content.
- A race is unavoidable: a file modified while it is being hashed may be recorded in either state.
- GUI verification is synchronous (the request waits for completion) but shows live progress by polling `/api/progress` while the server hashes files.
- Non-UTF-8 filenames work in the CLI. GUI display depends on browser/OS font support; Windows Unicode paths are handled via Win32 wide APIs.
- Fully tested on Linux only (gcc, clang, AddressSanitizer). The Windows build is untested, see above.
