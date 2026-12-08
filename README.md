# Nosana DNS Assist

An experimental community tool for testing whether faster DNS retries reduce intermittent Nosana connection delays. Maintained by [MachoDrone](https://github.com/MachoDrone); this is not an official Nosana product or a confirmed fix.

It runs a baseline, temporarily adjusts DNS retry settings inside the existing `nosana-node` container, restores the original settings, and produces a local comparison report. Leave Nosana running.

## Run directly from GitHub

Requirements: Linux, Python **3.10 or newer**, `sudo`/root access, and a running supported Nosana installation. No Python packages need to be installed.

**Connecting over SSH?** Use the [one-command background launch below](#using-ssh-without-interrupting-the-test) so you can close SSH safely. For a test already started in an ordinary SSH window, keep that window connected until its report is written.

For a foreground run, use this command in a terminal on the affected machine:

```sh
sudo python3 -I -c 'import hashlib,sys,urllib.request; u="https://raw.githubusercontent.com/MachoDrone/nosana-dns-assist/v0.1.0/nosana_dns_assist.py"; b=urllib.request.urlopen(u,timeout=30).read(2000001); hashlib.sha256(b).hexdigest()=="6453a2d2698507c2065149610f2634021e963139f21f986870b3b4a3595843c7" or sys.exit("Release checksum mismatch"); exec(compile(b,u,"exec"))'
```

Python fetches the versioned release into memory, checks its SHA-256, and executes it. There is no separate download step, saved application file, `curl`, `wget`, clone, or package installation. The command runs the exact checked release; it does not follow future changes to `main`.

Allow approximately **21 minutes plus collection overhead**:

| Phase | Default duration | What happens |
| --- | --- | --- |
| Baseline | 5 minutes | Measure the existing configuration and collect diagnostic events. |
| Trial | 15 minutes | Apply the temporary retry settings and continue collecting evidence. |
| Recovery | 1 minute | Restore the original settings, then check connectivity again. |

Press **Ctrl-C** to finish early. The program restores any active change before writing a partial report; an in-flight check can take a little time to finish. A reboot also removes the runtime-only change.

To check compatibility without applying the change, append `--check` to the command above. This still uses root to verify the selected installation.

## Using SSH without interrupting the test

For Ubuntu hosts, paste this **one command** into an ordinary SSH terminal. Ubuntu's built-in service manager starts the test in the background; no tmux, extra package or saved application file is needed.

```sh
sudo systemd-run --unit=nosana-dns-assist --description="Nosana DNS Assist temporary test" --collect --service-type=exec --property=KillMode=control-group --property=TimeoutStopSec=120 --property=SuccessExitStatus=130 --property=UMask=0077 --property=StandardOutput=journal --property=StandardError=journal --setenv=SUDO_UID="$(id -u)" --setenv=SUDO_GID="$(id -g)" python3 -I -c 'import hashlib,sys,urllib.request; u="https://raw.githubusercontent.com/MachoDrone/nosana-dns-assist/v0.1.0/nosana_dns_assist.py"; b=urllib.request.urlopen(u,timeout=30).read(2000001); hashlib.sha256(b).hexdigest()=="6453a2d2698507c2065149610f2634021e963139f21f986870b3b4a3595843c7" or sys.exit("Release checksum mismatch"); exec(compile(b,u,"exec"))'
```

Wait for `Running as unit: nosana-dns-assist.service` before closing SSH. That means the service started; it does not yet establish that the GitHub fetch, compatibility checks or trial succeeded. The service continues after SSH disconnects, finishes automatically, and attempts restoration before exiting. Nothing is enabled at boot; rebooting ends the test and removes the temporary DNS change.

After reconnecting to the same host, check progress and find the report location with:

```sh
sudo journalctl -u nosana-dns-assist -n 40 --no-pager
```

The last lines print `Send this one report: /tmp/nosana-dns-assist-.../REPORT.txt`. Share that file. Logs can include previous runs; use the latest run's timestamps and report path. Reports and journal entries remain after the temporary service finishes, subject to normal temporary-file cleanup and log retention. The completed service itself is removed, so an absent service in `systemctl status` is not proof that it never ran.

To stop early and allow cleanup:

```sh
sudo systemctl stop nosana-dns-assist
```

Wait for the stop command to return, then check the journal for restoration and the partial report. An interrupted diagnostic subprocess may be recorded as an error; check the report's restoration result. Closing SSH or pressing Ctrl-C while viewing logs does not stop this background test.

Run the launch command only once per test. Reconnecting does not require another launch. An active service with that name blocks a second service launch, but an existing foreground test is separate.

**Already running in an ordinary SSH window?** Keep that connection open until its report is written. This command starts a new run; it cannot move an existing run into the background. Do not launch it alongside a foreground test on the same node.

The foreground command above remains available when you want Ctrl-C to stop the test directly. The background command uses the same version-pinned, checksum-verified application. See the [systemd-run manual](https://www.freedesktop.org/software/systemd/man/255/systemd-run.html) for transient services.

## Supported installations

The program automatically selects exactly one supported installation:

- **Classic:** a running Docker `nosana/podman` wrapper containing `nosana-node`.
- **Native:** the Nosana-managed Podman service and its `nosana-node` container.

It stops if selection is ambiguous. Append `--wrapper podman` for a specific Docker wrapper, or `--native` for the managed native installation. A renamed wrapper can be selected with its actual name. Rootless, host-networked, and unrelated container layouts are not supported.

## What changes

The trial temporarily applies these resolver options inside the selected node container:

```text
options timeout:2 attempts:5
```

This asks the resolver to retry unanswered queries sooner while allowing more attempts. It keeps the existing DNS servers, search settings, and other resolver options. These values do not impose a strict ten-second limit on an entire lookup or application request.

The original managed resolver file remains underneath a temporary mount. Cleanup removes that mount and verifies restoration. The program does not restart Nosana, alter GPU workloads, change host DNS, tune CPU or packet priority, or change the separate FRPC container.

## Return the results

The terminal prints a new private directory under `/tmp/nosana-dns-assist-*` containing:

- **`REPORT.txt`** — phase durations, probe results, diagnostic event rates, coverage limitations, and restoration status.
- **`evidence.jsonl`** — structured samples supporting the report.

Review and attach **REPORT.txt** when sharing the result. Keep `evidence.jsonl` for detailed follow-up if requested. No files are uploaded automatically. Save them before rebooting or cleaning temporary files.

The collector records recognized error/transition categories and timestamps, not raw daemon log messages, environment dumps, wallet secrets, or authentication material. Reports contain runtime details and DNS/network addresses. Missing, rotated, or truncated logs are reported as coverage gaps rather than treated as proof that no errors occurred. Matching log records are not necessarily unique incidents.

## Interpreting a trial

Look for fewer error records per minute, shorter periods of connection errors, and successful job transitions. Baseline and trial periods can differ in workload or network conditions; a clean short run does not establish improvement.

The resolver change has shortened recovery in a controlled dropped-query test. Real-world effectiveness remains unproven. Existing DNS worker threads may retain their prior settings, and the tool cannot repair packet loss, every connection timeout, or separate FRPC failures. A run without the relevant error or job transition may be inconclusive.

## Options

Append options after the quoted Python command:

| Option | Purpose |
| --- | --- |
| `--check` | Verify compatibility without applying an overlay. |
| `--wrapper NAME` | Select one classic Docker wrapper. |
| `--native` | Select the Nosana-managed native runtime. |
| `--baseline-seconds N` | Baseline duration; default `300`, zero allowed. |
| `--trial-seconds N` | Trial duration; default `900`, must be positive. |
| `--recovery-seconds N` | Post-restoration duration; default `60`, zero allowed. |
| `--interval N` | Probe interval; default `10`, minimum `5` seconds. |
| `--expect-host NAME` | Refuse to run on a different short hostname. |
| `--help` / `--version` | Show usage or release version. |

For a useful comparison, keep the baseline and avoid changing other settings during the run.

## Development

The application uses the Python standard library. From a source checkout:

```sh
python3 -m unittest discover -s tests -v
python3 -m py_compile nosana_dns_assist.py
```

Tests do not require a GPU or permission to modify a running host. Real host experiments must separately verify installation identity, temporary application, and restoration. Report issues with the application version and a reviewed report; do not post credentials or unrestricted logs.

Released under the [MIT License](LICENSE). See [CHANGELOG.md](CHANGELOG.md) for release notes.
