# Third-Party Notices

This project (`astrbot-deadman`, MIT License) incorporates or adapts ideas, geometric icons, color-scale architectures, and interaction patterns strictly from permissive open-source licenses (MIT, ISC, Apache-2.0, BSD-3-Clause). Zero copyleft (GPL/AGPL/LGPL) source code is embedded in the application runtime or frontend.

---

## Frontend Design & UI References (Web Console)

### Lucide Icons
- **Source**: <https://github.com/lucide-icons/lucide>
- **License**: ISC License (portions derived from Feather Icons under the MIT License)
- **Usage**: Selected 24×24 geometric SVG vector path definitions adapted as self-contained offline DOM icon builders in `src/astrbot_deadman/web/ui/js/icons.js`.
- **Copyright**: Copyright (c) for portions of Lucide are held by Cole Bemis 2013–2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022–present (ISC).

### Radix Colors
- **Source**: <https://github.com/radix-ui/colors>
- **License**: MIT License
- **Usage**: 12-step perceptual contrast scale architecture and semantic surface/border/accent stepping adapted for Dark Obsidian Tungsten and Light Braun Ceramic palettes in `src/astrbot_deadman/web/ui/css/tokens.css`.

### Open Props
- **Source**: <https://github.com/argyleink/open-props>
- **License**: MIT License
- **Usage**: Calibrated CSS motion easing curves (`--ease-out-expo`, `--ease-spring`, `--ease-mechanical`) and spacing/elevation scale concepts adapted in `src/astrbot_deadman/web/ui/css/tokens.css`.

### Sonner
- **Source**: <https://github.com/emilkowalski/sonner>
- **License**: MIT License
- **Usage**: Stacked hover-fanning toast notification deck interaction pattern adapted in `src/astrbot_deadman/web/ui/js/ui/toast.js` and `src/astrbot_deadman/web/ui/css/overlays.css`.

### shadcn/ui & Radix Primitives
- **Source**: <https://github.com/shadcn-ui/ui>, <https://github.com/radix-ui/primitives>
- **License**: MIT License
- **Usage**: Accessible ARIA dialog focus-trapping, sliding-pill segmented controls, and CSS Grid `0fr -> 1fr` disclosure interaction patterns adapted in `src/astrbot_deadman/web/ui/js/ui/`.

---

## Optional Python Runtime & Packaging Dependencies

The core Python engine runs on the Python standard library alone (`dependencies = []`). Optional extras and standalone release builds may bundle:

- **cryptography** — Apache-2.0 OR BSD-3-Clause (<https://github.com/pyca/cryptography>) — optional AEAD archive encryption (`scrypt` + `AES-GCM`).
- **PyNaCl** — Apache-2.0 (<https://github.com/pyca/pynacl>) — optional GitHub Actions Secret sealed-box encryption.
- **PyYAML** — MIT (<https://github.com/yaml/pyyaml>) — optional YAML parser (fallback pure-stdlib parser included).
- **PyInstaller** — GPL-2.0-or-later with Bootloader Exception (<https://github.com/pyinstaller/pyinstaller>) — standalone executable packaging tool only; not imported or linked as runtime application code.
