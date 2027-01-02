# Changelog

All notable changes to Unlock PDF are documented here. Versions stay in the
`0.x` range until the owner declares 1.0.

## [0.2.0] - 2026-12-31

GPU acceleration and a device selector. Password verification (MD5 + RC4) now
runs on the GPU via OpenCL for the standard security handler, with the option to
use the CPU and GPU together on disjoint candidates.

### Added
- **GPU cracking engine** (`src/pdf/gpu/`): an OpenCL implementation of the
  standard-handler user-password check (RC4-40/R2, RC4-128/R3, AES-128/R4) that
  derives the key and verifies it entirely on the GPU. The OpenCL runtime is
  loaded at run time (`OpenCL.dll`), so no SDK or import library is required.
- **Device selection** across the CLI and GUI:
  - CLI: `--device cpu|gpu|both`, `--gpu-index N`, and `--list-devices`.
  - GUI: a CPU / GPU / Both selector plus a GPU picker (shown when a GPU is
    present; a dropdown when more than one is detected). Applies to both wordlist
    and brute-force runs.
- **Both mode**: the CPU threads and the GPU pull from one shared candidate
  cursor, so each tries passwords the other does not; the first match wins.
- Short per-revision test PDFs under `tests/pdfs/` for fast verification.

### Fixed
- Worked around an AMD OpenCL optimizer miscompilation of the inlined
  verification kernel by marking the MD5 and RC4 device functions `noinline`;
  GPU results now match the CPU reference exactly on R2/R3/R4.

### Notes
- GPU acceleration covers the standard security handler only. Other handlers,
  and any PDF the GPU path does not support, fall back to the CPU engine (with
  `--device gpu`, an unsupported PDF is reported rather than run on the CPU).

[0.2.0]: https://github.com/ASHRAF-2004/Unlock-PDF/releases/tag/v0.2.0

## [0.1.0] - 2026-12-31

First packaged release: a brand identity and a polished native Windows app on
top of the existing `pdf_password_retriever` engine.

### Added
- **Brand identity** under `assets/brand/`: an open-padlock mark (SVG + PNG), a
  wordmark lockup, a multi-resolution Windows `.ico`, documented color tokens
  (`colors.json`), and a reproducible raster generator (`generate_brand.py`).
- **Native Win32 desktop app** (`app/win32/`, "Unlock PDF.exe"):
  - Dark, brand-themed UI; DPI-aware (Per-Monitor v2); fast startup; fully
    offline; no telemetry; no stray console window.
  - Drag-and-drop for the locked PDF and the wordlist (routed by extension).
  - Live progress view: attempts, attempts/sec, elapsed, and current candidate.
  - Cancel; found-password reveal with encryption variant and a Copy button; a
    streaming engine log; a PDF Info panel; an About box with the version.
  - Keyboard shortcuts: Enter/Ctrl+R Unlock, Esc Cancel, Ctrl+I Info,
    Ctrl+Shift+C copy password, Ctrl+L clear log, F1 About.
  - Embedded icon, application manifest (Common-Controls v6, UTF-8), and
    version-info resource.
- **Build tooling**: `scripts/build-windows.ps1` builds the engine and GUI with
  clang++ (llvm-mingw) and windres — no CMake or MSVC required — and packages a
  versioned `.zip` under `dist/`.

### Changed
- Engine (`src/pdf/pdf_cracker.cpp`): optional live candidate sampling, printed
  only at the existing progress-throttle gate and only when the
  `UNLOCK_PDF_SHOW_CANDIDATE` environment variable is set. The GUI opts in; the
  CLI output is unchanged. **The password-search loop keeps its full native
  speed — the UI only observes it.**

[0.1.0]: https://github.com/ASHRAF-2004/Unlock-PDF/releases/tag/v0.1.0
