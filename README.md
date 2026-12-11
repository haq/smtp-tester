# SMTP Tester

Lightweight, single-binary, cross-platform desktop SMTP tester built with **Rust** and **`fltk-rs`**. Designed to be dragged and dropped onto servers (including Windows Server over RDP and GPU-less Linux VMs) with zero runtime dependencies.

## Features

- **Connection testing (`Test Connection`)** — DNS lookup, TCP connect with configurable timeout, server greeting, `EHLO` (with `HELO` fallback), `STARTTLS` / implicit `TLS` / plain, and `AUTH`.
- **Test email delivery (`Send Test Email`)** — sends a full RFC 5322 message with multiple comma-separated recipients and RFC 5321 dot-stuffing.
- **Pure-Rust TLS (`rustls`)** — loads both OS trust-store certificates (`rustls-native-certs`, supporting internal corporate CAs) and bundled WebPKI roots (`webpki-roots`), plus an optional toggle to allow self-signed/invalid certificates.
- **Live SMTP transcript** — streams client commands (with passwords redacted) and server responses in real time, with one-click copy and clear.

## Toolchain & Commands (`mise`)

Requires [`mise`](https://mise.jdx.dev/):

```sh
mise install      # Installs latest Rust toolchain
mise run run      # Run in debug mode
mise run test     # Run unit & loopback SMTP server tests
mise run clippy   # Lint with clippy (-D warnings)
mise run build    # Build optimized, stripped release binary (target/release/smtp-tester)
```

## Cross-Platform Builds (GitHub Actions)

[`.github/workflows/build.yml`](.github/workflows/build.yml) automatically lints, tests, and builds standalone binaries for **Windows (`x86_64`)**, **macOS (`arm64`)**, and **Linux (`x86_64`)** on every push to `main`, pull request, manual trigger (`workflow_dispatch`), and version tag (`v*`).

- **Download artifacts:** Open any workflow run in GitHub Actions to grab the compiled binaries.
- **Publish a release:** Tag a version and push it to attach all binaries + `SHA256SUMS.txt` to a GitHub Release:
  ```sh
  git tag v0.1.0
  git push origin v0.1.0
  ```
