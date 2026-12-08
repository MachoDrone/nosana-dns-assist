# Changelog

## 0.1.0 — 2026-12-08

Initial experimental release.

- One-command, version-pinned launch from GitHub using Python's HTTPS client and SHA-256 verification.
- Selection of standard Docker-wrapped or Nosana-managed native installations, with refusal of ambiguous targets.
- Baseline, temporary DNS retry trial, restoration, and recovery phases.
- Existing DNS servers retained; temporary `timeout:2 attempts:5` options confined to the selected node container.
- DNS/HTTPS probes and classified daemon events reported separately, with log-coverage limitations retained.
- Local text report and structured evidence; no automatic upload.
- Cleanup on interruption and failure, with restoration verification.

This release establishes an experimental comparison workflow. It does not claim that faster retries resolve an operator's connection errors.
