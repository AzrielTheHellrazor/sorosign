# Sorosign Design System (Awwwards + Hallmark)

## Concept Card
- **Idea:** A cryptographic seal for Soroban security disclosures, presented as a quiet obsidian poster rather than a noisy developer dashboard.
- **Metaphor:** Swiss diplomatic seal and orbital relay: vast dark negative space, one monumental headline, one rotating 3D dotted globe, and technical contract details separated onto `/contract.html`.
- **Signature:** Full-bleed 3D `dotted-globe` WebGL stage anchored in the hero with quiet orbital disclosure arcs.
- **Emotion:** Calm authority, precision, zero hype.
- **Motion verb:** Settle like stone (short opacity/transform transitions, continuous slow globe rotation, full `prefers-reduced-motion` fallback).
- **Screenshot frame:** The 1440x900 hero poster: monumental display type on the left, luminous dotted globe emerging from `#090A0C` on the right, under 25 words on screen.

## Art Direction
- **Palette (OLED-safe, single accent):**
  - `--bg`: `#090A0C` (deep carbon)
  - `--surface`: `#111318` (elevated carbon)
  - `--ink`: `#ECECEE` (off-white)
  - `--muted`: `#868F9E` (cool slate)
  - `--accent`: `#5AB9FC` (single ice-blue signal)
- **Typography:** `Instrument Sans` (display + body) paired with `DM Mono` (strictly for code and contract hashes on `contract.html`).
- **Pages:**
  1. `docs/index.html` (Home poster: Hero + Globe, 3-word protocol cadence, single closing action. ~75 words total.)
  2. `docs/contract.html` (Dedicated Testnet & CLI verification sheet: Contract ID, WASM hash, 9 functions, CLI commands.)
