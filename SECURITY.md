<div align="center">

<img src="public/veloce.svg" width="96" alt="Veloce logo" />

# Security Policy

**Reporting vulnerabilities in Veloce Desktop — privately and safely.**

[Back to Veloce Desktop](README.md) · [Privacy Policy](PRIVACY.md) · [Documentation](docs/README.md)

</div>

---

## Supported versions

Veloce Desktop is at version **0.3.12**. Security
fixes land on the `main` branch and in the next release; older builds are not maintained.

## Reporting a vulnerability

**Do not open a public issue for security problems.** Contact the developer privately:

- Telegram: [@h3dev](https://t.me/h3dev)
- Email: [h3dev.pira@gmail.com](mailto:h3dev.pira@gmail.com)

Include the app version, operating system, connection mode (System Proxy/TUN), steps to
reproduce and the impact. **Never send real subscription links, UUIDs, passwords or private
keys** — use dummy values.

## Security model, honestly

- Profiles are stored in an AES-GCM vault. By default the local key is in the same data
  directory; a separate vault password (Argon2id) protects against someone copying the data
  folder. It does not protect against malware running as your user.
- Hiddify's parser requires a short-lived plaintext input file on disk; a crash can leave a
  temporary file behind.
- TUN mode runs an elevated helper (UAC / polkit / macOS authorization). Approve only builds in
  trusted directories.
- There is no persistent system-wide firewall kill switch after a core crash.
- Windows builds are unsigned; macOS builds are ad-hoc signed, not notarized. Always verify
  downloads against `SHA256SUMS.txt` from the official release.
- The Hiddify core library and the Aether core binary are downloaded at build time and verified against the published
  archive digest (`scripts/core.py`); it is not forked or modified.

## Scope

In scope: this repository's Rust/React code, packaging and workflows. The Hiddify and Aether
cores themselves are upstream — report core vulnerabilities to
[hiddify-core](https://github.com/hiddify/hiddify-core) or
[CluvexStudio/Aether](https://github.com/CluvexStudio/Aether), though a heads-up here is welcome.
