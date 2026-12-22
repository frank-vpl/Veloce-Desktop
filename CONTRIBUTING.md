<div align="center">

<img src="public/veloce.svg" width="96" alt="Veloce logo" />

# Contributing to Veloce Desktop

[Back to Veloce Desktop](README.md) · [Documentation](docs/README.md) · [Building](docs/Building.md)

</div>

---

Thanks for helping. Veloce Desktop is GPL-3.0-only; by contributing you agree your work is
licensed the same way.

## Before you start

- Read [Building](docs/Building.md) and [Testing](docs/Testing.md).
- For bugs and features, open an issue first for anything non-trivial.
- Security problems go through [SECURITY.md](SECURITY.md), never public issues.
- **Never commit secrets** — no subscription links, UUIDs, passwords, keys or tokens, in code,
  tests, fixtures or screenshots. Use dummy values.

## Development

```sh
npm ci
python3 scripts/core.py
npm run tauri dev
```

- Rust: `cargo fmt` formatting, no warnings left behind.
- TypeScript/React: match the existing style in `src/`; run `npm run build` (type-checks).
- New interface strings: add them for all languages in the locale files, or clearly note
  English-only desktop strings in the pull request. Persian/Arabic must stay RTL-correct.
- Do not copy Android-only claims or behavior into desktop docs; verify against the desktop code.

## Checks before a pull request

```sh
npm test
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo test --manifest-path src-tauri/Cargo.toml --locked
```

Update README/docs/CHANGELOG when behavior changes. Keep pull requests focused: one change, one
reason.
