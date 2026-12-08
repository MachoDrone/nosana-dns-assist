# Changelog

## 0.2.0 — 2026-12-08

- Default launch applies continuous DNS retry assistance through a temporary systemd service and returns only after the overlay is active.
- SSH may close after the `Assist active` confirmation. Stop with `sudo systemctl stop nosana-dns-assist`; a reboot also removes assistance.
- No baseline, DNS/HTTPS probes, daemon-log collection, or reports in the default mode.
- Added `--foreground` for continuous assistance controlled directly with Ctrl-C.
- Moved timed comparison and reporting behind the explicit `--diagnose` option. `--check` remains a read-only compatibility/probe check.
- The service uses the verified in-memory application source without another download or saved application script. It is not enabled at boot and does not automatically restart.
- Existing version 0.1.0 runs are not migrated automatically.

The resolver settings and experimental status are unchanged. This release changes how assistance starts and stays active; it does not establish effectiveness against every connection error.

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
