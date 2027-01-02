<p align="center"><img src="wordmark.png" alt="Unlock PDF" width="440"></p>

# Unlock PDF — Brand identity

A password-recovery utility for PDFs you own. The brand reads as **fast, native, trustworthy** and stays inside the owner's portfolio **black / white / amber** family while carrying its own distinct mark.

## Name

**Unlock PDF** — kept. The name is plainly descriptive of the product and carries no genuine clash with a protected mark; the distinction lives in the logo, not a coined word.

## Mark

An **open padlock**: the shackle is lifted clear on the right — the moment of unlocking, not a shut lock. A keyhole is knocked out of the body. Geometric and bold so it stays legible down to a 16 px taskbar icon.

- `logo-mark.svg` — scalable mark on the app tile (gradient amber).
- `mark-512.png` — mark only, transparent, for flexible placement.
- `wordmark.svg` / `wordmark.png` — full lockup (mark + "Unlock PDF") on a dark banner.
- `app-icon-256.png`, `app-icon-512.png` — tile icons.
- `unlock-pdf.ico` — multi-resolution (16–256) Windows icon embedded in the `.exe`.

## Color tokens

Source of truth: [`colors.json`](colors.json).

| Token | Hex | Use |
|-------|-----|-----|
| Ink | `#0E0F12` | Window / icon-tile background |
| Surface | `#16181D` | Panels |
| Surface 2 | `#1E2128` | Inputs, raised cards |
| Line | `#2A2E37` | Borders, dividers |
| Paper | `#F6F6F3` | Primary text on dark |
| Muted | `#8A8F98` | Labels, secondary text |
| **Amber** | **`#F5A524`** | Primary brand, open shackle, run actions |
| Amber bright | `#FFB838` | Hover, gradient top |
| Amber deep | `#B9770F` | Pressed, gradient bottom |
| Success | `#4ADE80` | Password found |
| Danger | `#F87171` | Errors, cancel |

## Regenerating raster assets

```powershell
python assets/brand/generate_brand.py
```

Rasters are rendered from the vector geometry with 4× supersampling (needs Pillow). The `.ico` is multi-resolution so Windows picks the sharpest size per context.
