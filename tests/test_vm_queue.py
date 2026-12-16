"""Queue and worker integration tests. All samples and credentials are fixtures."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from flask import Flask, request

import sandbox_controller as vm
from vm_queue import install_queue
import vm_worker


def digest(data):
    return hashlib.sha256(data).hexdigest()


class QueueTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "fixture.exe"
        fixture = b"MZ harmless text fixture"
        self.path.write_bytes(fixture)
        self.sample = dict(sha256=digest(fixture), size=len(fixture))
        self.op, self.worker = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.settings = {
            "VM_QUEUE_POSTGRES_URL": "",
            "VM_QUEUE_OPERATOR_SHA256": digest(self.op.encode()),
            "VM_QUEUE_WORKER_SHA256": digest(self.worker.encode()),
            "VM_QUEUE_DB": str(Path(folder.name) / "queue.sqlite3"),
        }
        self.app = self.build()
        self.result = dict(launched=True, rollback_verified=True, disrupted=False,
                           process_count=2, reason="ok")

    def build(self):
        app = Flask("app")
        with patch.dict(os.environ, self.settings):
            install_queue(app, lambda: request.is_secure, lambda: "test", lambda *a, **k: (False, 0, 0))
        return app

    def call(self, route="jobs", key=None, data=None, origin="https://queue.test"):
        return self.app.test_client().open(
            "/api/vm/" + route, base_url=origin,
            headers={"Authorization": "Bearer " + (self.op if key is None else key)},
            method="GET" if data is None else "POST", json=data,
        )

    def create(self):
        res = self.call(data=self.sample)
        self.assertEqual(res.status_code, 201)
        return "jobs/" + res.json["id"]

    def test_auth_transport_roles_and_schema(self):
        self.assertEqual(self.call(key="").status_code, 401)
        self.assertEqual(self.call(key=self.worker).status_code, 401)
        self.assertEqual(self.call(origin="http://queue.test").status_code, 403)
        self.assertEqual(self.call("match", data=self.sample).status_code, 401)
        self.assertEqual(self.call(data=dict(self.sample, path="x")).status_code, 400)
        self.assertEqual(self.call(data=dict(self.sample, size=True)).status_code, 400)
        self.assertEqual(self.call(data={"extra": "a" * 2049}).status_code, 413)
        self.assertEqual(self.call(key=self.worker, data=self.sample).status_code, 401)
        self.settings["VM_QUEUE_WORKER_SHA256"] = self.settings["VM_QUEUE_OPERATOR_SHA256"]
        with self.assertRaises(RuntimeError):
            self.build()

    def test_cancel_match_and_expiry(self):
        job = self.create()
        self.assertEqual(self.call(data=self.sample).status_code, 409)
        self.assertIsNone(self.call("match", self.worker, dict(self.sample, size=123)).json["id"])
        self.assertEqual(self.call(job + "/cancel", self.worker, {}).status_code, 401)
        self.assertEqual(self.call(job + "/cancel", data={}).status_code, 200)
        self.assertEqual(self.call(job + "/claim", self.worker, self.sample).status_code, 409)
        self.create()
        with patch("vm_queue.time.time", return_value=time.time() + 3700):
            self.assertCountEqual([j["state"] for j in self.call().json["jobs"]], ["expired", "cancelled"])
        with patch("vm_queue.time.time", return_value=time.time() + 86500):
            self.assertFalse(self.call().json["jobs"])

    def test_atomic_claim_and_single_use_lease(self):
        job = self.create()
        self.assertEqual(self.call(job + "/claim", self.worker, dict(self.sample, size=1)).status_code, 409)
        with ThreadPoolExecutor(max_workers=2) as pool:
            calls = list(pool.map(lambda _: self.call(job + "/claim", self.worker, self.sample), range(2)))
        self.assertEqual(sorted(r.status_code for r in calls), [200, 409])
        lease = next(r.json["lease"] for r in calls if r.status_code == 200)
        self.assertEqual(self.call(job + "/cancel", data={}).status_code, 409)
        self.assertNotIn("lease", self.call().get_data(as_text=True))
        finish = job + "/finish"
        body = dict(lease=lease, result=self.result)
        self.assertEqual(self.call(finish, self.op, body).status_code, 401)
        self.assertEqual(self.call(finish, self.worker, dict(body, lease="bad")).status_code, 403)
        for bad in (dict(self.result, log="raw log"), dict(self.result, rollback_verified=False)):
            self.assertEqual(self.call(finish, self.worker, dict(body, result=bad)).status_code, 400)
        for _ in range(2):
            self.assertEqual(self.call(finish, self.worker, body).json["state"], "completed")
        self.app = self.build()
        self.assertEqual(self.call().json["jobs"][0]["result"], self.result)
        self.assertEqual(self.call(finish, self.worker, dict(body, result=dict(self.result, process_count=5))).status_code, 409)

    def test_interrupted_worker_is_never_reclaimed(self):
        job = self.create()
        self.assertEqual(self.call(job + "/claim", self.worker, self.sample).status_code, 200)
        with patch("vm_queue.time.time", return_value=time.time() + 1900):
            self.assertEqual(self.call().json["jobs"][0]["state"], "unknown")
            self.assertEqual(self.call(job + "/claim", self.worker, self.sample).status_code, 409)

    def test_heartbeat_progress_and_audit_with_public_route_names(self):
        def api(path, body=None, worker=True):
            return self.app.test_client().open(
                "/api/" + path, base_url="https://queue.test", json=body,
                method="POST" if body is not None else "GET",
                headers={"Authorization":"Bearer " + (self.worker if worker else self.op)})
        self.assertFalse(self.call().json["worker"]["online"])
        self.assertEqual(api("worker/heartbeat", {"phase":"available"}, False).status_code, 401)
        self.assertEqual(api("worker/heartbeat", {"phase":"shell"}).status_code, 400)
        self.assertEqual(api("worker/heartbeat", {"phase":"available"}).json["pending"], 0)
        self.assertTrue(self.call().json["worker"]["online"])
        with patch("vm_queue.time.time", return_value=time.time()+61):
            self.assertFalse(self.call().json["worker"]["online"])
        job = api("sandbox/jobs", self.sample, False).json["id"]
        self.assertEqual(self.call().json["counts"]["queued"], 1)
        lease = api("worker/claim", dict(self.sample, id=job)).json["lease"]
        payload = dict(phase="monitoring", id=job, lease=lease)
        self.assertEqual(api("worker/heartbeat", dict(payload, lease="bad")).status_code, 403)
        for _ in range(2):
            self.assertEqual(api("worker/heartbeat", payload).status_code, 200)
        self.assertEqual(api("sandbox/jobs/"+job).status_code, 401)
        status = api("sandbox/jobs/"+job, worker=False).json
        self.assertEqual(status["worker"]["phase"], "monitoring")
        self.assertEqual([e["event"] for e in status["events"]], ["queued", "claimed", "monitoring"])
        score = dict(self.result, prediction="BENIGN", confidence=87.4)
        body = dict(id=job, lease=lease, result=score)
        self.assertEqual(api("worker/results", dict(body, result=dict(score, confidence=101))).status_code, 400)
        self.assertEqual(api("worker/results", body).json["state"], "completed")
        self.assertEqual(api("worker/heartbeat", payload).status_code, 403)
        self.assertEqual(self.call().json["jobs"][0]["result"], score)
        self.assertEqual(self.call().json["counts"]["completed"], 1)
        self.assertFalse(self.call().json["worker"]["online"])

    def test_classification_requires_complete_telemetry(self):
        report = self.path.with_name("trace.txt")
        report.write_text("[PROCESS-SPAWN] cmd.exe\n[BEHAVIORAL-SUMMARY-TOKENS] cmd.exe powershell.exe\n",
                          encoding="utf8")
        result = dict(executed=True, rollback_verified=True, report_path=str(report))
        summary = vm_worker.summarize(result)
        self.assertIn(summary["prediction"], ("MALICIOUS", "BENIGN"))
        self.assertNotIn("cmd.exe", json.dumps(summary))
        self.assertNotIn("prediction", vm_worker.summarize(dict(result, guest_disrupted=True)))
        self.assertNotIn("prediction", vm_worker.summarize(dict(result, error="Incomplete monitoring")))

    def test_optional_postgres_adapter_uses_parameter_binding(self):
        from vm_queue import _Queries
        from unittest.mock import Mock
        connection = Mock()
        _Queries(connection, True).execute("SELECT id FROM jobs WHERE sha256=? AND size=?", ("f", 10))
        connection.execute.assert_called_once_with(
            "SELECT id FROM jobs WHERE sha256=%s AND size=%s", ("f", 10))
        self.settings["VM_QUEUE_POSTGRES_URL"] = "invalid"
        with self.assertRaises(RuntimeError):
            self.build()

    def test_worker_requires_matching_approved_local_bytes(self):
        job = self.create()

        class Client:
            def post(_, route, data):
                res = self.call(route, self.worker, data)
                self.assertEqual(res.status_code, 200)
                return res.json

        def fake_controller(path, emit_phase):
            emit_phase("monitoring")
            self.assertEqual(Path(path).read_bytes(), self.path.read_bytes())
            self.assertNotEqual(Path(path), self.path)
            return {"executed": True, "rollback_verified": True}

        with (patch.dict(os.environ, LOCALAPPDATA=str(self.path.parent)),
              patch.object(vm, "check_local_vm", return_value=None),
              patch.object(vm, "detonate_file", side_effect=fake_controller) as run):
            other = self.path.with_name("other.exe")
            other.write_bytes(b"MZ different file")
            with self.assertRaises(ValueError):
                vm_worker.process_one(Client(), other, ask=lambda _: job[5:13])
            vm_worker.process_one(Client(), self.path, ask=lambda _: "")
            run.assert_not_called()
            vm_worker.process_one(Client(), self.path, ask=lambda _: job[5:13])
            run.assert_called_once()
            self.assertFalse(Path(run.call_args.args[0]).exists())
        self.assertEqual(self.call().json["jobs"][0]["state"], "completed")

    @unittest.skipUnless(os.environ.get("TEST_PREVIEW_BROWSER") == "1", "Requires Chromium")
    def test_browser_sign_in_request_cancel_lock(self):
        from playwright.sync_api import sync_playwright
        import url_scanner

        seen = []

        def dispatch(route):
            req = route.request
            url = urlsplit(req.url)
            if url.hostname != "queue.test":
                route.abort()
                return
            if req.method == "POST":
                seen.append(json.loads(req.post_data))
            with self.app.test_client().open(url.path, method=req.method, data=req.post_data_buffer,
                                             base_url="https://queue.test", headers=req.headers) as resp:
                route.fulfill(status=resp.status_code, content_type=resp.content_type, body=resp.data)

        with sync_playwright() as pw:
            browser = pw.chromium.launch(**url_scanner._chromium_options(pw.chromium.executable_path))
            page = browser.new_page()
            page.set_default_timeout(6500)
            page.route("**/*", dispatch)
            page.goto("https://queue.test/vm")
            page.fill("#key", self.op)
            page.click("#login button")
            page.get_by_text("Offline", exact=True).wait_for()
            page.set_input_files("#sample", str(self.path))
            page.click("#submit button")
            page.wait_for_selector("article button")
            self.assertEqual(seen, [self.sample])
            self.assertIn(self.sample["sha256"], page.inner_text("#history"))
            self.assertEqual(page.inner_text("#queued"), "1")
            self.call("heartbeat", self.worker, {"phase":"available"})
            page.click("#refresh")
            page.get_by_text("Online", exact=True).wait_for()
            page.click("article summary")
            self.assertIn("Request received", page.inner_text("article ol"))
            page.click("article button")
            page.get_by_text("CANCELLED", exact=True).wait_for()
            page.click("#lock")
            self.assertFalse(page.inner_text("#history"))
            self.assertEqual(page.input_value("#key"), "")
            browser.close()


class VMChecks(unittest.TestCase):
    def test_heartbeat_does_not_overwrite_approval_prompt(self):
        from unittest.mock import Mock
        client = Mock()
        heartbeat = vm_worker.Heartbeat(client)
        heartbeat.stage("waiting")

        def reply(route, body):
            self.assertEqual((route, body), ("heartbeat", {"phase":"waiting"}))
            heartbeat.stopped.set()
            heartbeat.changed.set()
            return {"pending": 1}

        client.post.side_effect = reply
        with patch("builtins.print") as output:
            heartbeat._run()
            output.assert_not_called()
        self.assertIn("Pending requests: 1", heartbeat.status)

    def test_explicit_job_approval_can_correct_typo_or_cancel(self):
        from unittest.mock import Mock
        job = "1234abcd" + "e" * 24
        ask = Mock(side_effect=["wrong", "1234ABCD"])
        self.assertTrue(vm_worker.confirm_job(job, ask))
        self.assertEqual(ask.call_count, 2)
        self.assertIn("1234abcd", ask.call_args.args[0])
        self.assertFalse(vm_worker.confirm_job(job, lambda _: ""))
        self.assertFalse(vm_worker.confirm_job(job, lambda _: "not-the-code"))

    def test_recoverable_path_error_keeps_listener_open_and_redacts_input(self):
        with (tempfile.TemporaryDirectory() as logdir,
              patch.dict(os.environ, LOCALAPPDATA=logdir),
              patch.object(vm, "check_local_vm", return_value=None),
              patch.object(vm_worker, "Heartbeat") as heartbeat,
              patch.object(vm_worker, "_choose_file", return_value="chosen.exe"),
              patch("builtins.input", side_effect=["private-name.txt", "f", "q"]),
              patch.object(vm_worker, "process_one", side_effect=[ValueError("private-name"), None]) as run):
            heartbeat.return_value.payload = {"phase":"available"}
            vm_worker.run_worker(None)
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args.args[1], Path("chosen.exe"))
            heartbeat.return_value.close.assert_called_once()
            log = (Path(logdir) / "ThreatSandbox" / "worker.log").read_text()
            self.assertIn("before_claim_error ValueError", log)
            self.assertNotIn("private-name", log)

    def test_unverified_rollback_stops_with_an_error(self):
        with (tempfile.TemporaryDirectory() as logdir,
              patch.dict(os.environ, LOCALAPPDATA=logdir),
              patch.object(vm, "check_local_vm", return_value=None),
              patch.object(vm_worker, "Heartbeat") as heartbeat,
              patch("builtins.input", side_effect=["fixture.exe"]),
              patch.object(vm_worker, "process_one", return_value={"rollback_verified": False})):
            with self.assertRaises(vm_worker.WorkerStop):
                vm_worker.run_worker(None)
            heartbeat.return_value.close.assert_called_once()

    def test_readonly_preflight(self):
        raw = ('VMState="poweroff"\nnic1="none"\nclipboard="disabled"\ndraganddrop="disabled"\n'
               'SnapshotName="First"\nSnapshotName-1="CleanState"\nCurrentSnapshotName="First"')
        with (patch.dict(os.environ, THREAT_SANDBOX_VM_MODE="auto"),
              patch.object(vm, "GUEST_PASS", "test-only"), patch.object(vm, "VBOXMANAGE_CMD", __file__),
              patch.object(vm, "SNAPSHOT_NAME", "CleanState"), patch.object(vm, "run_cmd", return_value=raw) as run):
            self.assertIsNone(vm.check_local_vm())
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][1], "showvminfo")
            run.return_value = raw.replace("CleanState", "Wrong")
            self.assertIn("VBOX_SNAPSHOT_NAME", vm.check_local_vm())
            run.return_value = "ERROR: E_ACCESSDENIED"
            self.assertIn("before guest login", vm.check_local_vm())
            with patch.dict(os.environ, THREAT_SANDBOX_VM_MODE="static"):
                self.assertIn("PowerShell", vm.check_local_vm())

    def test_guest_login_failure_stops_retrying(self):
        with patch.object(vm, "run_cmd", return_value="ERROR: GuestSessionWrap VERR_AUTHENTICATION_FAILURE") as run:
            ready, detail = vm._wait_for_guest_ready("test")
            self.assertFalse(ready)
            self.assertTrue(vm._guest_login_failed(detail))
            self.assertEqual(run.call_count, 1)
