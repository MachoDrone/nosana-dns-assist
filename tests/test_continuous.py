"""Unprivileged fixtures for continuous assist and transient-service startup."""
import contextlib
import base64
import hashlib
import io
import stat
import types
import unittest
import zlib
from unittest import mock

from test_assist import app


class ActiveOverlayValidationTests(unittest.TestCase):
    DATA = b"nameserver 192.0.2.53\noptions timeout:2 attempts:5\n"

    def check_fixture(self, *, mount_id=73, data=None, size=None,
                      mode=stat.S_IFREG | 0o644, identity=(True, True), fails=False):
        overlay = app.NamespaceOverlay.__new__(app.NamespaceOverlay)
        overlay.pid = 12345
        overlay.identity_alive = mock.Mock(side_effect=identity)
        active = {"overlayMountId": 73, "trialSha256": hashlib.sha256(self.DATA).hexdigest()}
        metadata = types.SimpleNamespace(st_mode=mode, st_size=len(self.DATA) if size is None else size)
        with mock.patch.object(app.os, "open", return_value=91) as opened, \
             mock.patch.object(app.os, "fstat", return_value=metadata), \
             mock.patch.object(app.os, "read", return_value=self.DATA if data is None else data) as read, \
             mock.patch.object(app.os, "close") as closed, \
             mock.patch.object(app.pathlib.Path, "read_text", return_value="pos:\t0\nmnt_id:\t%d\n" % mount_id), \
             mock.patch.object(app.LIBC, "mount") as mounted, \
             mock.patch.object(app.LIBC, "umount2") as unmounted:
            if fails:
                with self.assertRaises(RuntimeError):
                    overlay.check_active(active)
            else:
                overlay.check_active(active)
                read.assert_called_once_with(91, 65537)
            if identity[0]:
                opened.assert_called_once_with("/proc/12345/root/etc/resolv.conf", app.os.O_RDONLY | app.os.O_NOFOLLOW)
                closed.assert_called_once_with(91)
            else:
                opened.assert_not_called()
                closed.assert_not_called()
            mounted.assert_not_called()
            unmounted.assert_not_called()

    def test_exact_owned_mount_and_content_validate_without_modification(self):
        self.check_fixture()

    def test_mount_content_identity_and_file_shape_changes_are_refused(self):
        for changes in ({"mount_id": 74}, {"data": self.DATA + b"# edited\n"},
                        {"identity": (False,)}, {"identity": (True, False)},
                        {"size": 65537}, {"mode": stat.S_IFDIR | 0o755}):
            with self.subTest(changes=changes):
                self.check_fixture(**changes, fails=True)


class ContinuousAssistTests(unittest.TestCase):
    def setUp(self):
        self.timeline = []
        self.stopped = False
        self.active = False
        self.runtime = mock.Mock()
        self.runtime.overlay_arguments.return_value = {"pid": 12345}
        self.runtime.probe_round.side_effect = AssertionError("Continuous assist must not probe")
        self.runtime.log_sources.side_effect = AssertionError("Continuous assist must not collect logs")
        self.overlay = mock.Mock()
        self.overlay.channel = None
        self.overlay.start.side_effect = self.activate
        self.overlay.close.side_effect = self.restore
        self.factory = mock.Mock(return_value=self.overlay)

    def activate(self):
        self.active = True
        self.timeline.append("active")
        return {"event": "active"}

    def restore(self):
        self.active = False
        self.timeline.append("restored")
        return {"event": "restored", "restorationVerified": True}

    def sleep(self, _seconds):
        self.assertTrue(self.active, "The first wait must follow activation, not a baseline")
        self.timeline.append("sleep")
        self.stopped = True

    def notify(self, *_args, **_kwargs):
        self.assertTrue(self.active)
        self.timeline.append("ready")

    def run_assist(self, **kwargs):
        with mock.patch.object(app, "write_report", side_effect=AssertionError("No default report")), \
             contextlib.redirect_stdout(io.StringIO()):
            return app.run_continuous(
                self.runtime, stop=lambda: self.stopped, overlay_factory=self.factory,
                sleep=self.sleep, notify=kwargs.pop("notify", self.notify), **kwargs)

    def test_applies_before_waiting_and_readiness_without_diagnostics(self):
        result = self.run_assist()
        self.assertEqual(self.timeline, ["active", "ready", "sleep", "restored"])
        self.overlay.close.assert_called_once()
        self.runtime.probe_round.assert_not_called()
        self.runtime.log_sources.assert_not_called()
        self.assertTrue(result["restoration"]["restorationVerified"])
        self.assertFalse(self.active)
        self.assertEqual(result["exitCode"], 0)

    def test_identity_change_during_assist_restores_and_fails(self):
        def identity_check():
            if self.active:
                raise RuntimeError("Target process identity changed")
        self.runtime.check_identity.side_effect = identity_check
        result = self.run_assist()
        self.overlay.close.assert_called_once()
        self.assertFalse(self.active)
        self.assertNotEqual(result["exitCode"], 0)
        self.assertNotIn("ready", self.timeline)

    def test_notification_failure_restores_and_fails(self):
        def unavailable_notification(*_args, **_kwargs):
            self.assertTrue(self.active)
            raise OSError("notify socket unavailable")
        result = self.run_assist(notify=unavailable_notification)
        self.overlay.close.assert_called_once()
        self.assertFalse(self.active)
        self.assertNotEqual(result["exitCode"], 0)

    def test_overlay_mismatch_before_ready_restores_without_notifying(self):
        self.overlay.check_active.side_effect = RuntimeError("Owned overlay changed")
        notify = mock.Mock()
        result = self.run_assist(notify=notify)
        notify.assert_not_called()
        self.overlay.close.assert_called_once()
        self.assertFalse(self.active)
        self.assertEqual(result["error"], "RuntimeError")
        self.assertNotEqual(result["exitCode"], 0)

    def test_overlay_mismatch_after_ready_stops_and_restores(self):
        self.overlay.check_active.side_effect = [None, RuntimeError("Owned overlay changed")]
        result = self.run_assist()
        self.assertEqual(self.timeline, ["active", "ready", "restored"])
        self.assertEqual(self.overlay.check_active.call_count, 2)
        self.overlay.close.assert_called_once()
        self.assertFalse(self.active)
        self.assertEqual(result["error"], "RuntimeError")
        self.assertNotEqual(result["exitCode"], 0)

    def test_failed_activation_never_notifies_and_attempts_cleanup(self):
        self.overlay.start.side_effect = RuntimeError("Activation refused")
        notify = mock.Mock()
        events = []
        result = self.run_assist(notify=notify, emit=events.append)
        notify.assert_not_called()
        self.overlay.close.assert_called_once()
        self.assertNotEqual(result["exitCode"], 0)
        self.assertNotIn("assist_active", [event["event"] for event in events])

    def test_interrupt_and_runtime_error_restore_before_return(self):
        for failure in (KeyboardInterrupt(), OSError("synthetic runtime failure")):
            with self.subTest(failure=type(failure).__name__):
                self.setUp()
                self.sleep = mock.Mock(side_effect=failure)
                result = self.run_assist()
                self.overlay.close.assert_called_once()
                self.assertFalse(self.active)
                self.assertTrue(result["restoration"]["restorationVerified"])
                if isinstance(failure, OSError):
                    self.assertNotEqual(result["exitCode"], 0)
                    self.assertEqual(result["error"], "OSError")

    def test_unverified_cleanup_is_never_success(self):
        self.overlay.close.side_effect = None
        self.overlay.close.return_value = {"event": "cleanup_error"}
        result = self.run_assist()
        self.assertNotEqual(result["exitCode"], 0)
        self.assertFalse(result["restoration"].get("restorationVerified", False))


class ServiceTransportTests(unittest.TestCase):
    SOURCE = ('# UTF-8 transport fixture: café\n'
              'literal = "$(touch /tmp/MUST_NOT_RUN) `id` $HOME \\\"quoted\\\""\n'
              'print("FIXTURE:" + literal)\n'
              'print("SOURCE:" + __import__("base64").b64encode(b).decode())\n').encode("utf-8")

    def test_source_is_exact_compressed_stdin_and_bootstrap_does_not_refetch(self):
        command = app.service_command(self.SOURCE, ["--native"])
        encoded = [item.split("StandardInputData=", 1)[1]
                   for item in command if "StandardInputData=" in item]
        self.assertEqual(len(encoded), 1)
        compressed = base64.b64decode(encoded[0], validate=True)
        self.assertEqual(zlib.decompress(compressed), self.SOURCE)
        self.assertIn("-I", command)
        self.assertIn("-c", command)
        self.assertEqual(command[command.index("-c") + 1], app.SERVICE_BOOTSTRAP)
        self.assertFalse(any(item in ("bash", "sh", "curl", "wget") for item in command))
        self.assertFalse(any("--setenv" in item or "--expand-environment=yes" in item for item in command))
        self.assertNotIn("MUST_NOT_RUN", " ".join(command))
        namespace = {"__name__": "fixture"}
        fake_stdin = types.SimpleNamespace(buffer=io.BytesIO(compressed))
        output = io.StringIO()
        with mock.patch.object(app.sys, "stdin", fake_stdin), \
             mock.patch.object(app.socket, "socket", side_effect=AssertionError("Unexpected network refetch")), \
             mock.patch.object(app.subprocess, "run", side_effect=AssertionError("Unexpected shell/subprocess")), \
             contextlib.redirect_stdout(output):
            exec(app.SERVICE_BOOTSTRAP, namespace)
        lines = output.getvalue().splitlines()
        self.assertEqual(base64.b64decode(lines[1].removeprefix("SOURCE:")), self.SOURCE)
        self.assertIn("$(touch /tmp/MUST_NOT_RUN)", lines[0])
        self.assertIn("`id`", lines[0])
        self.assertIn("$HOME", lines[0])

    def test_service_properties_require_readiness_and_stop_the_entire_group(self):
        command = app.service_command(self.SOURCE, ["--wrapper", "gpu2"])
        properties = [item.removeprefix("--property=") for item in command]
        for required in ("Type=notify", "NotifyAccess=main", "KillMode=control-group",
                         "Restart=no", "StandardInput=data", "UMask=0077"):
            self.assertIn(required, properties)
        self.assertEqual(command.count("--service-child"), 1)
        self.assertIn("--wrapper", command)
        self.assertEqual(command[command.index("--wrapper") + 1], "gpu2")

    def test_memory_source_uses_exact_loaded_bytes_without_file_or_network(self):
        with mock.patch.object(app, "b", self.SOURCE, create=True), \
             mock.patch.object(app.pathlib.Path, "read_bytes", side_effect=AssertionError("Unexpected disk read")):
            self.assertEqual(app.service_source(), self.SOURCE)


class ServiceLaunchTests(unittest.TestCase):
    ABSENT = {"LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead"}
    ACTIVE = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running"}

    def setUp(self):
        self.args = types.SimpleNamespace(wrapper=None, native=True, expect_host="test-host")

    def test_existing_unit_is_refused_without_subprocess_or_replacement(self):
        for state in (self.ACTIVE, {"LoadState": "loaded", "ActiveState": "failed"},
                      {"LoadState": "masked", "ActiveState": "inactive"}):
            with self.subTest(state=state), \
                 mock.patch.object(app, "service_state", return_value=state), \
                 mock.patch.object(app.subprocess, "run") as run, \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertNotEqual(app.launch_service(ServiceTransportTests.SOURCE, self.args), 0)
                run.assert_not_called()

    def test_success_requires_active_post_state_and_uses_argv_without_shell_or_environment(self):
        output = io.StringIO()
        completed = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch.object(app, "service_state", side_effect=[self.ABSENT, self.ACTIVE]), \
             mock.patch.object(app.subprocess, "run", return_value=completed) as run, \
             contextlib.redirect_stdout(output):
            self.assertEqual(app.launch_service(ServiceTransportTests.SOURCE, self.args), 0)
        arguments, kwargs = run.call_args
        command = arguments[0]
        self.assertIsInstance(command, list)
        self.assertFalse(kwargs.get("shell", False))
        self.assertNotIn("env", kwargs)
        self.assertIn("--native", command)
        self.assertEqual(command[command.index("--expect-host") + 1], "test-host")
        self.assertIn("Assist active; SSH can close", output.getvalue())

    def test_failed_or_uncertain_startup_never_prints_active(self):
        cases = (
            (types.SimpleNamespace(returncode=1, stdout="SYNTHETIC_SECRET", stderr="SYNTHETIC_SECRET"), []),
            (types.SimpleNamespace(returncode=0, stdout="", stderr=""),
             [{"LoadState": "loaded", "ActiveState": "failed", "SubState": "failed"}]),
            (app.subprocess.TimeoutExpired(["systemd-run"], 220), []),
        )
        for completion, later_states in cases:
            output = io.StringIO()
            kwargs = {"side_effect": completion} if isinstance(completion, BaseException) else {"return_value": completion}
            with self.subTest(completion=type(completion).__name__), \
                 mock.patch.object(app, "service_state", side_effect=[self.ABSENT, *later_states]), \
                 mock.patch.object(app.subprocess, "run", **kwargs), contextlib.redirect_stdout(output):
                self.assertNotEqual(app.launch_service(ServiceTransportTests.SOURCE, self.args), 0)
            self.assertNotIn("Assist active;", output.getvalue())
            self.assertNotIn("SYNTHETIC_SECRET", output.getvalue())


class ModeDispatchTests(unittest.TestCase):
    def test_default_starts_service_without_local_diagnostics_or_reports(self):
        source = ServiceTransportTests.SOURCE
        with mock.patch.object(app.os, "geteuid", return_value=0), \
             mock.patch.object(app, "service_source", return_value=source), \
             mock.patch.object(app, "launch_service", return_value=0) as launch, \
             mock.patch.object(app, "discover_runtime", side_effect=AssertionError("Unexpected parent runtime discovery")), \
             mock.patch.object(app, "run_assessment", side_effect=AssertionError("Unexpected diagnostics")), \
             mock.patch.object(app, "write_report", side_effect=AssertionError("Unexpected report")), \
             mock.patch.object(app.tempfile, "mkdtemp", side_effect=AssertionError("Unexpected report directory")):
            self.assertEqual(app.main([]), 0)
        launch.assert_called_once()
        actual_source, args = launch.call_args.args
        self.assertEqual(actual_source, source)
        self.assertFalse(args.diagnose)
        self.assertFalse(args.foreground)

    def test_foreground_and_service_child_use_continuous_runner(self):
        for arguments, needs_notify in ((["--foreground"], False), (["--service-child"], True)):
            runtime = mock.Mock(mode="native")
            runtime.readiness.return_value = {}
            with self.subTest(arguments=arguments), \
                 mock.patch.object(app.os, "geteuid", return_value=0), \
                 mock.patch.dict(app.os.environ, {"NOTIFY_SOCKET": "/synthetic/notify"}), \
                 mock.patch.object(app.signal, "signal"), \
                 mock.patch.object(app, "discover_runtime", return_value=runtime), \
                 mock.patch.object(app, "run_continuous", return_value={"exitCode": 0}) as continuous, \
                 mock.patch.object(app, "launch_service", side_effect=AssertionError("Unexpected nested service")), \
                 mock.patch.object(app, "run_assessment", side_effect=AssertionError("Unexpected diagnostics")), \
                 mock.patch.object(app, "write_report", side_effect=AssertionError("Unexpected report")), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(app.main(arguments), 0)
            continuous.assert_called_once()
            self.assertIs(continuous.call_args.args[0], runtime)
            if needs_notify:
                self.assertTrue(callable(continuous.call_args.kwargs["notify"]))
            else:
                self.assertIsNone(continuous.call_args.kwargs["notify"])
            runtime.probe_round.assert_not_called()
            runtime.log_sources.assert_not_called()

    def test_service_child_hides_notify_socket_from_runtime_but_retains_ready_address(self):
        address = "/synthetic/systemd-notify"
        runtime = mock.Mock(mode="native")
        def discovery(*_args):
            self.assertNotIn("NOTIFY_SOCKET", app.os.environ)
            return runtime
        def readiness():
            app.command(["synthetic-runtime", "inspect"])
            return {}
        def runtime_command(*_args, **_kwargs):
            self.assertNotIn("NOTIFY_SOCKET", app.os.environ)
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        def continuous(_runtime, **kwargs):
            self.assertNotIn("NOTIFY_SOCKET", app.os.environ)
            kwargs["notify"]()
            return {"exitCode": 0}
        runtime.readiness.side_effect = readiness
        with mock.patch.object(app.os, "geteuid", return_value=0), \
             mock.patch.dict(app.os.environ, {"NOTIFY_SOCKET": address}), \
             mock.patch.object(app.signal, "signal"), \
             mock.patch.object(app, "discover_runtime", side_effect=discovery), \
             mock.patch.object(app.subprocess, "run", side_effect=runtime_command) as process, \
             mock.patch.object(app, "run_continuous", side_effect=continuous), \
             mock.patch.object(app, "notify_ready") as notify, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app.main(["--service-child"]), 0)
            process.assert_called_once()
            notify.assert_called_once_with(address)

    def test_selector_expansion_characters_are_refused_before_service_start(self):
        for arguments in (["--wrapper", "gpu$(id)"], ["--expect-host", "%H"]):
            with self.subTest(arguments=arguments), \
                 mock.patch.object(app, "launch_service") as launch, \
                 contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    app.main(arguments)
                self.assertEqual(raised.exception.code, 2)
                launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
