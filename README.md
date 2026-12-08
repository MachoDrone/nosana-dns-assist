# Nosana DNS Assist

Temporary DNS retry assistance for a running Nosana node. Maintained by [MachoDrone](https://github.com/MachoDrone) as an experimental community tool, not an official Nosana product or a confirmed fix.

**Version 0.2.0 applies assistance after compatibility checks and keeps it active until stopped or the host reboots.** The default mode has no timed test, DNS probes, daemon-log collection, or reports. Leave Nosana running.

## Start assistance

Requirements: Linux with systemd, Python **3.10 or newer**, `sudo`/root access, and a supported running Nosana installation. No extra Python packages are required.

Paste this one command into a terminal on the host:

```sh
sudo python3 -I -c 'import hashlib,sys,urllib.request; u="https://raw.githubusercontent.com/MachoDrone/nosana-dns-assist/v0.2.0/nosana_dns_assist.py"; b=urllib.request.urlopen(u,timeout=30).read(2000001); hashlib.sha256(b).hexdigest()=="66847a44be1efd66529bd86f26358960a8f5fe80ae33562c82334b0414dc372f" or sys.exit("Release checksum mismatch"); exec(compile(b,u,"exec"))'
```

Wait for **`Assist active`**. That confirms the temporary settings are applied. **You can then close SSH**; assistance continues as a temporary background service. Launch once on each intended host. Reconnecting does not require another launch.

Python fetches the pinned release into memory and verifies its SHA-256 before running it. The service uses those same verified bytes. No separate download step, repeat download, saved application script, `curl`, `wget`, clone, or package installation is needed.

## Stop or check status

Stop assistance and restore the original settings:

```sh
sudo systemctl stop nosana-dns-assist
```

Check whether it is running (the temporary service may disappear after stopping):

```sh
sudo systemctl status nosana-dns-assist --no-pager
```

Rebooting also ends assistance. It is **not enabled at boot**, does not automatically restart, and stops if the selected node, runtime, or temporary resolver settings change, or their state cannot be verified. Brief startup, restoration, and error messages go to the system journal; the default mode does not collect Nosana diagnostic logs.

For assistance attached to your terminal, append **`--foreground`** to the launch command. In that mode, **Ctrl-C restores the settings and exits**. Keep that terminal connected while using it.

## What changes

Inside the selected `nosana-node` container, assistance temporarily applies:

```text
options timeout:2 attempts:5
```

This asks the resolver to retry unanswered DNS requests sooner while allowing more attempts. Existing DNS servers, search settings, and other resolver options stay the same. These values are not a strict ten-second limit on a complete lookup or application request.

The original managed resolver file stays underneath a temporary mount. Stopping removes that mount and verifies restoration. The program does not restart Nosana, alter GPU workloads, change host DNS, tune CPU or packet priority, or change the separate FRPC container.

The retry mechanism has reduced delay in a controlled dropped-query test. Benefit for actual connection errors remains unproven, and some already-running DNS workers may retain their old settings. Assistance does not repair underlying packet loss or every connection timeout.

## Supported installations

Automatic selection requires exactly one supported installation:

- **Classic:** a running Docker `nosana/podman` wrapper containing `nosana-node`.
- **Native:** the Nosana-managed Podman service and its `nosana-node` container.

If selection is ambiguous, append `--wrapper podman` for a specific Docker wrapper or `--native` for the managed native installation. Use the actual wrapper name if renamed. Rootless, host-networked, and unrelated layouts are not supported.

Append `--check` for an optional compatibility check and one bounded DNS/HTTPS probe round. It applies no assistance and creates no report. `--help` and `--version` show usage and the release version.

## Optional diagnostics

Diagnostics are **opt-in**. Stop active assistance first, then append `--diagnose` if you want a foreground comparison run. It uses a five-minute baseline, fifteen-minute trial, and one-minute recovery, plus collection overhead. Keep SSH connected; Ctrl-C finishes early and restores the settings.

This mode writes local `REPORT.txt` and `evidence.jsonl` files. Nothing is uploaded automatically. Probe results, classified daemon events, and coverage gaps are reported separately; a clean short run is not proof of a fix.

The `--baseline-seconds`, `--trial-seconds`, `--recovery-seconds`, and `--interval` options configure diagnostics, not default continuous assistance.

## Upgrading from 0.1.0

Version 0.1.0 was a timed diagnostic comparison. Its commands and running processes are **not migrated automatically**. Finish or stop an old run before launching version 0.2.0.

## Development

From a source checkout:

```sh
python3 -m unittest discover -s tests -v
python3 -m py_compile nosana_dns_assist.py
```

Tests do not require a GPU or permission to modify a running host. Real host checks must separately verify target identity, application, and restoration. Do not post credentials or unrestricted logs in issues.

Released under the [MIT License](LICENSE). See [CHANGELOG.md](CHANGELOG.md).
