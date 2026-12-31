# Changelog

All notable changes to Unlock PDF are documented here. Versions stay in the
`0.x` range until the owner declares 1.0.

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
