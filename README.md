<p align="center"><img src="assets/brand/wordmark.png" alt="Unlock PDF" width="440"></p>

<p align="center">Recover the password for a PDF <strong>you own</strong> — a fast native Windows app over a C++ search engine.</p>

<p align="center"><img src="docs/screenshot.png" alt="Unlock PDF app" width="620"></p>

> Use Unlock PDF only on documents you are authorized to open. It does not break
> encryption — it tries passwords you supply (a wordlist) or generates candidates
> (brute force) against the PDF's own key check.

---

## Download (recommended)

Grab the latest `UnlockPDF-<version>-win64.zip` from the
[Releases](https://github.com/ASHRAF-2004/Unlock-PDF/releases) page, unzip it, and
run **`Unlock PDF.exe`**. Keep `pdf_password_retriever.exe` next to it — the app
launches it as its engine.

No install, no runtime, fully offline, no telemetry.

## The app

- **Drag-and-drop** the locked PDF and an optional wordlist onto the window.
- **CPU / GPU / Both** device selector (plus a GPU picker when more than one GPU
  is present). GPU acceleration covers the standard security handler; in **Both**
  mode the CPU and GPU share one candidate stream and never retry each other's.
- **Live progress:** attempts, attempts/sec, elapsed time, and the current
  candidate, with Cancel.
- **Found-password reveal** with the encryption type and a one-click **Copy**.
- **PDF Info** panel and an **About** box with the version.
- Keyboard: `Enter`/`Ctrl+R` Unlock · `Esc` Cancel · `Ctrl+I` Info ·
  `Ctrl+Shift+C` copy password · `Ctrl+L` clear log · `F1` About.

The GUI never slows the search: the engine runs as a separate process at full
native speed and the UI only observes its output.

## Build from source

### The Windows app (clang++, no CMake needed)

Needs [llvm-mingw](https://github.com/mstorsjo/llvm-mingw) (`clang++`, `windres`)
on `PATH`. From the repo root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
```

This builds the engine and `Unlock PDF.exe` into `build/` and packages a zip into
`dist/`. Add `-Run` to launch the app when it finishes.

### The command-line engine (cross-platform, CMake)

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

The engine appears at `build/pdf_password_retriever(.exe)`.

## Command-line usage

Test passwords from a wordlist (one per line):

```powershell
.\pdf_password_retriever.exe --pdf locked.pdf --wordlist passwords.txt
```

Helpful options:

- `--min-length <n>` / `--max-length <n>` — length range for brute force (no wordlist).
- `--include-uppercase` / `--exclude-uppercase` (and `lowercase`, `digits`, `special`).
- `--custom-chars <chars>` / `--use-custom-only` — restrict the alphabet.
- `--threads <n>` — worker threads (default: all cores).
- `--device cpu|gpu|both` — where to run (default: `cpu`); `both` splits
  candidates between the CPU and GPU.
- `--gpu-index <n>` / `--list-devices` — choose and enumerate OpenCL GPUs.
- `--info <file>` — show PDF encryption details without cracking.

GPU acceleration applies to the standard security handler (RC4-40, RC4-128,
AES-128). Unsupported PDFs fall back to the CPU engine.

## Brand

Identity, logo and color tokens live in [`assets/brand/`](assets/brand/).

## Versioning

Released as `0.x` until the owner declares 1.0. See [CHANGELOG.md](CHANGELOG.md).

<sub>© Ashraf Ali Hussain Al-Saloul</sub>
