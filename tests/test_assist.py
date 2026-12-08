"""Focused, unprivileged tests for the public diagnostic trial.

These tests use synthetic logs and fakes. They never contact a node or alter DNS.
"""
import contextlib
import datetime
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock


APP_PATH = pathlib.Path(__file__).resolve().parents[1] / "nosana_dns_assist.py"
SPEC = importlib.util.spec_from_file_location("nosana_dns_assist", APP_PATH)
app = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = app
SPEC.loader.exec_module(app)


class ResolverChangeTests(unittest.TestCase):
    def test_only_retry_options_change(self):
        original = (
            b"# generated resolver\nsearch dns.podman .\n"
            b"nameserver 192.0.2.53\nnameserver 198.51.100.53\n"
            b"options ndots:2 timeout:5 attempts:2 rotate\n"
        )
        expected = (
            "# generated resolver\nsearch dns.podman .\n"
            "nameserver 192.0.2.53\nnameserver 198.51.100.53\n"
            "options ndots:2 rotate\n" + app.MARKER + "\n"
            "options timeout:2 attempts:5\n"
        ).encode()
        self.assertEqual(app.transform(original), expected)

    def test_no_reload_and_existing_trial_are_refused(self):
        for original in (
            b"nameserver 192.0.2.53\noptions no-reload\n",
            (app.MARKER + "\nnameserver 192.0.2.53\n").encode(),
        ):
            with self.subTest(original=original), self.assertRaises(RuntimeError):
                app.transform(original)

    def test_host_namespace_is_refused_before_opening_handles(self):
        with mock.patch.object(app.os, "geteuid", return_value=0), \
             mock.patch.object(app, "process_start", return_value="123"), \
             mock.patch.object(app, "namespace_id", return_value=(1, 2)), \
             mock.patch.object(app.os, "open") as opened:
            with self.assertRaisesRegex(RuntimeError, "host or wrapper"):
                app.NamespaceOverlay(12345)
            opened.assert_not_called()


class CleanupProtocolTests(unittest.TestCase):
    def make_overlay(self, channel):
        overlay = app.NamespaceOverlay.__new__(app.NamespaceOverlay)
        overlay.channel = channel
        overlay.worker = None
        overlay.result = None
        for name in ("ns_fd", "root_fd", "proc_fd", "lock_fd"):
            setattr(overlay, name, None)
        return overlay

    def test_late_activation_is_not_mistaken_for_restoration(self):
        channel = mock.Mock()
        overlay = self.make_overlay(channel)
        restored = {"event": "restored", "restorationVerified": True}
        with mock.patch.object(app, "receive", side_effect=[{"event": "active"}, restored]):
            self.assertEqual(overlay.close(), restored)
        channel.close.assert_called_once()

    def test_signaled_worker_can_return_restoration_after_broken_pipe(self):
        channel = mock.Mock()
        channel.sendall.side_effect = BrokenPipeError()
        overlay = self.make_overlay(channel)
        restored = {"event": "restored", "restorationVerified": True}
        with mock.patch.object(app, "receive", return_value=restored):
            self.assertEqual(overlay.close(), restored)

    def test_missing_cleanup_result_is_not_success(self):
        overlay = self.make_overlay(mock.Mock())
        with mock.patch.object(app, "receive", side_effect=RuntimeError("worker lost")):
            result = overlay.close()
        self.assertEqual(result["event"], "cleanup_unconfirmed")
        self.assertNotIn("restorationVerified", result)


class MemoryLauncherTests(unittest.TestCase):
    def test_help_runs_without_a_local_script_file_or_root(self):
        output = io.StringIO()
        with mock.patch.object(sys, "argv", ["github-release", "--help"]), \
             mock.patch("os.geteuid", return_value=1000), \
             contextlib.redirect_stdout(output):
            try:
                exec(compile(APP_PATH.read_bytes(), "https://example.invalid/release.py", "exec"),
                     {"__name__": "__main__"})
            except SystemExit as exc:
                self.assertIn(exc.code, (None, 0))
        self.assertIn("--help", output.getvalue())


STAMP = "2026-01-02T03:04:05.123456789Z"


def log_line(message):
    return f"{STAMP} stderr F {message}\n"


class TimestampTests(unittest.TestCase):
    def test_fraction_precision_and_offsets_normalize_to_utc(self):
        expected_values = (
            ("2026-01-02T03:04:05.1Z", "2026-01-02T03:04:05.100000+00:00"),
            ("2026-01-02T03:04:05.123Z", "2026-01-02T03:04:05.123000+00:00"),
            ("2026-01-02T03:04:05.123456Z", "2026-01-02T03:04:05.123456+00:00"),
            ("2026-01-02T03:04:05.123456789Z", "2026-01-02T03:04:05.123456+00:00"),
            ("2026-01-02T03:04:05.123456789+02:30", "2026-01-02T00:34:05.123456+00:00"),
            ("2026-01-02T03:04:05Z", "2026-01-02T03:04:05+00:00"),
        )
        for value, expected in expected_values:
            with self.subTest(value=value):
                self.assertEqual(app.parse_timestamp(value), expected)

    def test_invalid_or_timezone_free_timestamps_are_discarded(self):
        for value in (None, [], "not-a-timestamp", "2026-01-02T03:04:05.123456789",
                      "2026-01-02T03:04:05", "2026-13-02T03:04:05Z", "2026-01-02T03:04:05+25:00"):
            with self.subTest(value=value):
                self.assertIsNone(app.parse_timestamp(value))


class LogPrivacyTests(unittest.TestCase):
    def test_error_output_is_allowlisted_not_redacted_raw_text(self):
        line = log_line(
            "fetch failed Connect Timeout Error UND_ERR_CONNECT_TIMEOUT "
            "url=https://private.invalid/path?token=SYNTHETIC_SECRET "
            "wallet=DEMO_WALLET_DO_NOT_RETAIN environment=DO_NOT_RETAIN_ENV"
        )
        event = app.parse_log_line(line, "node")
        self.assertIsInstance(event, dict)
        self.assertEqual(set(event), {"utc", "source", "kind", "category"})
        self.assertEqual(event["source"], "node")
        self.assertEqual(event["kind"], "error")
        encoded = json.dumps(event)
        for forbidden in ("SYNTHETIC_SECRET", "DEMO_WALLET", "DO_NOT_RETAIN_ENV",
                          "private.invalid", "fetch failed"):
            self.assertNotIn(forbidden, encoded)
        parsed = datetime.datetime.fromisoformat(event["utc"].replace("Z", "+00:00"))
        self.assertEqual(parsed.replace(microsecond=0),
                         datetime.datetime(2026, 1, 2, 3, 4, 5,
                                           tzinfo=datetime.timezone.utc))

    def test_one_error_line_remains_one_event(self):
        event = app.parse_log_line(log_line(
            "HostManagerUnreachableError fetch failed UND_ERR_CONNECT_TIMEOUT "
            "ConnectTimeoutError EAI_AGAIN"), "node")
        self.assertIsInstance(event, dict)
        self.assertEqual(event["kind"], "error")

    def test_unrelated_log_payload_is_discarded(self):
        self.assertIsNone(app.parse_log_line(log_line(
            "arbitrary output secret=SYNTHETIC_SECRET wallet=DEMO_WALLET"), "node"))

    def test_probe_output_keeps_only_fixed_targets_and_measurements(self):
        raw = {
            "kind": "https_normal", "name": "api.nosana.io", "ok": True,
            "ms": 12.5, "mode": "normal", "utc": STAMP,
            "code": "secret=SYNTHETIC_SECRET", "wallet": "DEMO_WALLET",
            "environment": {"TOKEN": "SYNTHETIC_SECRET"},
            "value": {"status": 404, "remote": "192.0.2.80", "dnsMs": 2.0,
                      "body": "SYNTHETIC_SECRET", "headers": {"auth": "DEMO_WALLET"}},
        }
        result = app.sanitize_probe_record(raw)
        encoded = json.dumps(result)
        self.assertEqual(result["value"], {"status": 404, "remote": "192.0.2.80", "dnsMs": 2.0})
        for forbidden in ("SYNTHETIC_SECRET", "DEMO_WALLET", "environment", "headers", "body"):
            self.assertNotIn(forbidden, encoded)
        raw["name"] = "private.invalid/?token=SYNTHETIC_SECRET"
        self.assertNotIn("name", app.sanitize_probe_record(raw))
        self.assertIsNone(app.sanitize_probe_record({"kind": "dump_environment", "value": raw}))


class LogCursorTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = pathlib.Path(self.directory.name) / "node.log"
        self.path.write_text(log_line("getaddrinfo EAI_AGAIN historical"))
        self.cursor = app.LogCursor(self.path, "node")
        self.assertEqual(self.cursor.prime(), [])

    def append(self, value):
        with self.path.open("a") as stream:
            stream.write(value)

    def test_baseline_starts_at_current_end_and_does_not_recount(self):
        self.assertEqual(self.cursor.poll(), ([], []))
        self.append(log_line("getaddrinfo EAI_AGAIN new"))
        events, issues = self.cursor.poll()
        self.assertEqual(len(events), 1)
        self.assertEqual(issues, [])
        self.assertEqual(self.cursor.poll(), ([], []))

    def test_partial_line_is_not_counted_until_complete(self):
        self.append(f"{STAMP} stderr F getaddrinfo EAI_AGAIN")
        events, issues = self.cursor.poll()
        self.assertEqual(events, [])
        self.assertEqual(issues, [])
        self.append(" complete\n")
        events, issues = self.cursor.poll()
        self.assertEqual(len(events), 1)
        self.assertEqual(issues, [])
        self.assertEqual(self.cursor.poll(), ([], []))

    def test_rotation_records_gap_and_reads_new_file_once(self):
        self.path.rename(self.path.with_suffix(".old"))
        self.path.write_text(log_line("getaddrinfo EAI_AGAIN rotated"))
        events, issues = self.cursor.poll()
        self.assertEqual(len(events), 1)
        self.assertIn("rotat", json.dumps(issues).lower())
        self.assertEqual(self.cursor.poll(), ([], []))

    def test_truncation_records_gap_and_reads_new_bytes_once(self):
        self.append("padding that will be removed\n" * 20)
        self.cursor.poll()
        self.path.write_text(log_line("getaddrinfo EAI_AGAIN truncated"))
        events, issues = self.cursor.poll()
        self.assertEqual(len(events), 1)
        self.assertIn("truncat", json.dumps(issues).lower())
        self.assertEqual(self.cursor.poll(), ([], []))

    def test_temporarily_missing_log_is_not_reported_as_clean_coverage(self):
        displaced = self.path.with_suffix(".away")
        self.path.rename(displaced)
        events, issues = self.cursor.poll()
        self.assertEqual(events, [])
        self.assertTrue(issues)
        displaced.rename(self.path)
        self.append(log_line("getaddrinfo EAI_AGAIN newly appended"))
        events, issues = self.cursor.poll()
        self.assertEqual(len(events), 1, "Old retained errors must not be re-counted after a gap")

    def test_preexisting_partial_record_is_excluded_from_baseline(self):
        self.path.write_text(f"{STAMP} stderr F getaddrinfo EAI_AGAIN old")
        self.cursor.prime()
        self.append(" completed after startup\n" + log_line("EAI_AGAIN new"))
        events, issues = self.cursor.poll()
        self.assertEqual(len(events), 1)
        self.assertEqual(issues, [])

    def test_rotation_does_not_join_unrelated_partial_records(self):
        self.append(f"{STAMP} stderr F getaddrinfo EAI_AGAIN partial")
        self.cursor.poll()
        self.path.rename(self.path.with_suffix(".old"))
        self.path.write_text(log_line("unrelated new record"))
        events, issues = self.cursor.poll()
        self.assertEqual(events, [])
        self.assertTrue(issues)

    def test_same_inode_truncation_regrown_past_offset_is_a_gap(self):
        previous_inode = self.path.stat().st_ino
        self.path.write_text(log_line("EAI_AGAIN first new record") +
                             log_line("EAI_AGAIN second new record") +
                             "unrelated padding\n" * 20)
        self.assertEqual(self.path.stat().st_ino, previous_inode)
        events, issues = self.cursor.poll()
        self.assertEqual(len(events), 2)
        self.assertTrue(issues, "A regrown truncated file must not look continuously observed")
        self.assertEqual(self.cursor.poll(), ([], []))


class LayoutSelectionTests(unittest.TestCase):
    def test_only_unambiguous_valid_layout_is_automatic(self):
        self.assertEqual(app.choose_layout(["nosana-node"], False), ("classic", "nosana-node"))
        self.assertEqual(app.choose_layout([], True), ("native", None))
        for wrappers, native_present in (([], False), (["gpu1", "gpu2"], False), (["gpu1"], True)):
            with self.subTest(wrappers=wrappers, native_present=native_present), self.assertRaises(RuntimeError):
                app.choose_layout(wrappers, native_present)

    def test_explicit_selection_does_not_permit_unknown_runtime(self):
        self.assertEqual(app.choose_layout(["gpu1", "gpu2"], True, wrapper="gpu2"),
                         ("classic", "gpu2"))
        self.assertEqual(app.choose_layout(["gpu1"], True, native=True), ("native", None))
        for kwargs in ({"wrapper": "unidentified"}, {"native": True},
                       {"wrapper": "gpu1", "native": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(RuntimeError):
                app.choose_layout(["gpu1"], False, **kwargs)


class LogContainerIdentityTests(unittest.TestCase):
    def setUp(self):
        self.runtime = app.Runtime.__new__(app.Runtime)
        self.runtime.client = ["synthetic-podman"]
        self.runtime.log_identities = {
            "node": {"id": "a" * 64, "started": STAMP, "path": "/private/node/ctr.log"},
            "api_frpc": {"id": "b" * 64, "started": STAMP, "path": "/private/frpc/ctr.log"},
        }

    def inspect_line(self, source, **changes):
        value = {**self.runtime.log_identities[source], "status": "running", **changes}
        return "|".join((value["id"], value["status"], value["started"],
                         json.dumps({"Path": value["path"]})))

    def test_unchanged_sources_have_no_identity_coverage_issue(self):
        output = "\n".join(self.inspect_line(source) for source in ("node", "api_frpc"))
        with mock.patch.object(app, "command", return_value=output):
            self.assertEqual(self.runtime.check_log_sources(), [])

    def test_stopped_restarted_replaced_or_redirected_proxy_marks_only_its_role(self):
        for change in ({"status": "exited"}, {"started": "2026-01-02T04:00:00Z"},
                       {"id": "c" * 64}, {"path": "/secret/SYNTHETIC_SECRET/ctr.log"}):
            with self.subTest(change=change):
                output = self.inspect_line("node") + "\n" + self.inspect_line("api_frpc", **change)
                with mock.patch.object(app, "command", return_value=output):
                    self.assertEqual(self.runtime.check_log_sources(),
                                     [{"source": "api_frpc", "category": "container_changed"}])

    def test_failed_identity_check_retains_no_raw_command_payload(self):
        with mock.patch.object(app, "command", side_effect=RuntimeError("SYNTHETIC_SECRET wallet=DEMO_WALLET")):
            self.assertEqual(self.runtime.check_log_sources(), [
                {"source": "node", "category": "identity_unavailable"},
                {"source": "api_frpc", "category": "identity_unavailable"},
            ])

    def test_log_discovery_uses_observed_podman_ps_field_and_standard_paths(self):
        # Both deployed Podman versions expose .ID in ps, while inspect exposes .Id.
        # Their observed k8s-file schema uses Type/Path and these distinct roots.
        node_id, proxy_id = "a" * 64, "b" * 64
        for mode, base in (
            ("classic", "/var/lib/containers/storage/overlay-containers/"),
            ("native", "/var/lib/nosana/containers/overlay-containers/"),
        ):
            with self.subTest(mode=mode):
                runtime = app.Runtime(mode, {"nodeId": node_id, "wrapperId": "d" * 64,
                                             "wrapperPid": 12345})
                def observed_command(arguments):
                    if "ps" in arguments:
                        self.assertEqual(arguments[-3:], ["ps", "--format", "{{.ID}}|{{.Names}}"])
                        return proxy_id[:12] + "|frpc-api-example\n" + "c" * 12 + "|frpc-job-example\n"
                    inspected = arguments[arguments.index("inspect") + 1]
                    self.assertIn(inspected, (node_id, proxy_id[:12]))
                    identity = node_id if inspected == node_id else proxy_id
                    self.assertEqual(arguments[-1],
                                     "{{.Id}}|{{.State.Status}}|{{.State.StartedAt}}|{{json .HostConfig.LogConfig}}")
                    config = {"Type": "k8s-file", "Path": base + identity + "/userdata/ctr.log"}
                    return "|".join((identity, "running", STAMP, json.dumps(config)))
                with mock.patch.object(app, "command", side_effect=observed_command):
                    sources = runtime.log_sources()
                prefix = "/proc/12345/root" if mode == "classic" else ""
                self.assertEqual(sources, [
                    ("node", pathlib.Path(prefix + base + node_id + "/userdata/ctr.log")),
                    ("api_frpc", pathlib.Path(prefix + base + proxy_id + "/userdata/ctr.log")),
                ])
                self.assertEqual(runtime.log_identities["api_frpc"], {
                    "id": proxy_id, "started": STAMP, "path": base + proxy_id + "/userdata/ctr.log",
                })


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class AssessmentHarness:
    """No namespace, process, network or root operations; time is simulated."""
    mode = "classic"
    readiness_info = {"runtime": "classic"}

    def __init__(self):
        self.clock = FakeClock()
        self.active = False
        self.timeline = []
        self.overlay_count = 0
        self.close_count = 0
        self.sources = [("node", None), ("api_frpc", None)]
        self.on_probe = None
        self.cleanup = {"event": "restored", "restorationVerified": True}
        self.probe_seconds = 0.25

    def readiness(self):
        return self.readiness_info

    def log_sources(self):
        return self.sources

    def check_identity(self):
        self.timeline.append(("identity", self.active))

    def overlay_arguments(self):
        return {"pid": 12345}

    def overlay_factory(self, **_arguments):
        self.overlay_count += 1
        owner = self

        class FakeOverlay:
            def start(self):
                owner.active = True
                owner.timeline.append(("activate", True))
                return {"event": "active"}

            def close(self):
                owner.close_count += 1
                owner.timeline.append(("restore", owner.active))
                if isinstance(owner.cleanup, BaseException):
                    raise owner.cleanup
                owner.active = owner.cleanup.get("restorationVerified") is not True
                return dict(owner.cleanup)

        return FakeOverlay()

    def probe_round(self):
        self.clock.now += self.probe_seconds
        self.timeline.append(("probe", self.active))
        if self.on_probe:
            self.on_probe()
        return [{"kind": "os_lookup", "ok": True, "ms": 12.0}]

    def emit(self, event):
        if event["event"] == "phase_start":
            self.timeline.append((event["phase"], self.active))

    def run(self, durations=None, **kwargs):
        return app.run_assessment(
            self, durations or {"baseline": 2, "trial": 2, "recovery": 1},
            interval=1, overlay_factory=self.overlay_factory,
            clock=self.clock.monotonic, sleep=self.clock.sleep, emit=self.emit, **kwargs)


class AssessmentFlowTests(unittest.TestCase):
    def test_trial_is_between_real_baseline_and_restored_recovery(self):
        harness = AssessmentHarness()
        result = harness.run()
        phases = [event for event in harness.timeline if event[0] in ("baseline", "trial", "recovery")]
        self.assertEqual(phases, [("baseline", False), ("trial", True), ("recovery", False)])
        self.assertEqual(harness.close_count, 1)
        self.assertFalse(harness.active)
        self.assertEqual(result["exitCode"], 0)
        self.assertEqual(list(result["phases"]), ["baseline", "trial", "recovery"])
        for phase in result["phases"].values():
            self.assertGreater(phase["rounds"], 0)
            self.assertGreater(phase["seconds"], 0)

    def test_interrupt_during_baseline_applies_nothing(self):
        harness = AssessmentHarness()
        def interrupt():
            raise KeyboardInterrupt()
        harness.on_probe = interrupt
        result = harness.run()
        self.assertEqual(result["exitCode"], 130)
        self.assertTrue(result["interrupted"])
        self.assertEqual(harness.overlay_count, 0)
        self.assertEqual(result["restoration"]["event"], "not_applied")
        self.assertNotIn("recovery", result["phases"])

    def test_trial_interrupt_and_error_restore_before_return(self):
        for failure, expected in ((KeyboardInterrupt(), 130),
                                  (RuntimeError("secret=SYNTHETIC_SECRET"), 1)):
            with self.subTest(failure=type(failure).__name__):
                harness = AssessmentHarness()
                def fail_when_active():
                    if harness.active:
                        raise failure
                harness.on_probe = fail_when_active
                result = harness.run()
                self.assertEqual(result["exitCode"], expected)
                self.assertEqual(harness.close_count, 1)
                self.assertFalse(harness.active)
                self.assertTrue(result["restoration"]["restorationVerified"])
                self.assertNotIn("recovery", result["phases"])
                self.assertNotIn("SYNTHETIC_SECRET", app.render_report(result))

    def test_signal_stop_flag_restores_and_skips_recovery(self):
        harness = AssessmentHarness()
        stopped = [False]
        def stop_when_active():
            stopped[0] = harness.active
        harness.on_probe = stop_when_active
        result = harness.run(stop=lambda: stopped[0])
        self.assertEqual(result["exitCode"], 130)
        self.assertEqual(harness.close_count, 1)
        self.assertFalse(harness.active)
        self.assertNotIn("recovery", result["phases"])

    def test_unverified_cleanup_is_nonzero_and_never_recovery(self):
        for cleanup in ({"event": "cleanup_error"}, {"event": "restored"},
                        OSError("secret=SYNTHETIC_SECRET")):
            with self.subTest(cleanup=type(cleanup).__name__):
                harness = AssessmentHarness()
                harness.cleanup = cleanup
                result = harness.run()
                self.assertEqual(result["exitCode"], 1)
                self.assertEqual(result["error"], "RestorationUnverified")
                self.assertEqual(harness.close_count, 1)
                self.assertNotIn("recovery", result["phases"])
                self.assertNotIn("SYNTHETIC_SECRET", app.render_report(result))

    def test_healthy_probes_do_not_assert_daemon_improvement(self):
        harness = AssessmentHarness()
        result = harness.run()
        for phase in result["phases"].values():
            self.assertEqual(phase["probe_summary"]["os_lookup||"]["errors"], 0)
            for daemon in phase["daemon_summary"].values():
                self.assertFalse(daemon["coverageComplete"])
                self.assertIsNone(daemon["errorRecordsPerMinute"])
        report = app.render_report(result)
        self.assertIn("Probe summaries (separate from daemon evidence)", report)
        self.assertIn("Healthy probes alone do not prove improvement", report)
        self.assertIn("post-job behavior was not demonstrated", report)

    def test_daemon_rate_uses_actual_elapsed_time_and_records_once(self):
        harness = AssessmentHarness()
        harness.probe_seconds = 2.5
        with tempfile.TemporaryDirectory() as directory:
            log = pathlib.Path(directory) / "node.log"
            log.write_text(log_line("EAI_AGAIN historical"))
            harness.sources = [("node", log), ("api_frpc", None)]
            def append_error():
                with log.open("a") as stream:
                    stream.write(log_line("EAI_AGAIN fetch failed UND_ERR_CONNECT_TIMEOUT"))
            harness.on_probe = append_error
            with mock.patch.object(app, "utc_now", return_value=app.parse_timestamp(STAMP)):
                result = harness.run({"baseline": 1, "trial": 1, "recovery": 1})
        for phase in result["phases"].values():
            stats = phase["daemon_summary"]["node"]
            self.assertEqual(phase["seconds"], 2.5)
            self.assertEqual(stats["matchingErrorRecords"], 1)
            self.assertTrue(stats["coverageComplete"])
            self.assertEqual(stats["errorRecordsPerMinute"], 24.0)

    def test_retained_old_log_cannot_imply_clean_coverage_after_container_changes(self):
        harness = AssessmentHarness()
        harness.check_log_sources = lambda: [{"source": "api_frpc", "category": "container_changed"}]
        with tempfile.TemporaryDirectory() as directory:
            retained_log = pathlib.Path(directory) / "frpc.log"
            retained_log.write_text("")
            harness.sources = [("node", None), ("api_frpc", retained_log)]
            result = harness.run()
        for phase in result["phases"].values():
            stats = phase["daemon_summary"]["api_frpc"]
            self.assertFalse(stats["coverageComplete"])
            self.assertEqual(stats["coverageIssues"], ["container_changed"])
            self.assertIsNone(stats["errorRecordsPerMinute"])

    def test_main_writes_report_after_interrupt_restoration(self):
        harness = AssessmentHarness()
        real_run = app.run_assessment
        real_write = app.write_report
        def interrupt_trial():
            if harness.active:
                raise KeyboardInterrupt()
        harness.on_probe = interrupt_trial
        def run(runtime, durations, interval, **kwargs):
            return real_run(runtime, durations, interval, overlay_factory=harness.overlay_factory,
                            clock=harness.clock.monotonic, sleep=harness.clock.sleep, **kwargs)
        def write(directory, result):
            self.assertEqual(harness.close_count, 1)
            self.assertFalse(harness.active)
            harness.timeline.append(("report", False))
            return real_write(directory, result)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.object(app.os, "geteuid", return_value=0), \
             mock.patch.object(app, "discover_runtime", return_value=harness), \
             mock.patch.object(app.signal, "signal"), \
             mock.patch.object(app.tempfile, "mkdtemp", return_value=directory), \
             mock.patch.object(app, "run_assessment", side_effect=run), \
             mock.patch.object(app, "write_report", side_effect=write), \
             mock.patch.object(app, "give_reports_to_invoker"), \
             contextlib.redirect_stdout(io.StringIO()):
            code = app.main(["--diagnose", "--baseline-seconds", "1", "--trial-seconds", "1",
                             "--recovery-seconds", "1", "--interval", "5"])
            self.assertEqual(code, 130)
            self.assertTrue((pathlib.Path(directory) / "REPORT.txt").exists())
        self.assertLess(harness.timeline.index(("restore", True)),
                        harness.timeline.index(("report", False)))


if __name__ == "__main__":
    unittest.main()
