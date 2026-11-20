# Third-Party Notices

ReSec AI is dual-licensed under the MIT License (`LICENSE-MIT`) and the Apache License, Version 2.0 (`LICENSE-APACHE`).

This repository incorporates or adapts components and specifications from the following open-source projects:

---

## 1. Prime Agent (MIT License)

- **Origin:** `crates/resec-{types,telemetry,agent,ai,models,core,daemon,tui,cli}` (adapted and rebranded from `crates/pa-*`), `install-rust.sh`, and RLM runtime/skills.
- **Copyright:**
  - Copyright (c) 2025-2026 Prime Intellect Ltd.
  - Originally ported from the Prime Agent TypeScript product, Copyright (c) 2025 Mario Zechner.
- **License:** MIT License

```text
The MIT License (MIT)

Copyright (c) 2025-2026 Prime Intellect Ltd.

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

---

This software is a port of the Prime Agent TypeScript product, originally
Copyright (c) 2025 Mario Zechner, used under the MIT License.
```

---

## 2. Craft Anything (MIT OR Apache-2.0)

- **Origin:** `xtask/` (`layers`, `secrets`, `locks`, `notices`, `ci`), `resec-sandbox` process runner, and `resec-craft-*` evidence/format/disassembly/analysis/rebuild crates.
- **Copyright:** Copyright (c) 2026 ArtCraft Team and the Craft Anything contributors.
- **License:** Dual-licensed under the MIT License and the Apache License, Version 2.0 (`MIT OR Apache-2.0`).

```text
MIT License

Copyright (c) 2026 ArtCraft Team and the Craft Anything contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 3. OpenCode — Behavioural, UX, and Wire-Shape Specification (MIT License)

- **Usage:** Used strictly as a behavioural, UX, and wire-shape specification for classic-mode tools, permissions, configuration, HTTP/SSE server routes, and TUI workflows. All corresponding ReSec AI logic is implemented natively in Rust.
- **Copyright:** Copyright (c) 2025 opencode.
- **License:** MIT License.

---

## 4. Vendored Crates

### `crossterm` (`vendor/crossterm`)
- **Copyright:** Copyright (c) 2019 Timon Post
- **License:** MIT License (`vendor/crossterm/LICENSE`)
- **Modifications:** Caps the Kitty keyboard protocol support query poll to 250 ms (`vendor/crossterm/src/terminal/sys/file_descriptor.rs`).
