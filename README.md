# Nosana DNS Assist

An experimental community tool for testing whether faster DNS retries reduce intermittent Nosana connection delays. Maintained by [MachoDrone](https://github.com/MachoDrone); this is not an official Nosana product or a confirmed fix.

It runs a baseline, temporarily adjusts DNS retry settings inside the existing `nosana-node` container, restores the original settings, and produces a local comparison report. Leave Nosana running.

## Run directly from GitHub

Requirements: Linux, Python **3.10 or newer**, `sudo`/root access, and a running supported Nosana installation. No Python packages need to be installed.

Run this command in a terminal on the affected machine:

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
