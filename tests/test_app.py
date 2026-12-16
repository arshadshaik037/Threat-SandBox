"""Automated unit and integration tests for Threat Sandbox."""

import io
import os
from pathlib import Path
import ssl
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import app as sandbox_app
import sandbox_controller
import url_scanner


OFFLINE_VM = 'VMState="poweroff"\nnic1="none"\nclipboard="disabled"\ndraganddrop="disabled"'


class ThreatSandboxTests(unittest.TestCase):
    def setUp(self):
        sandbox_app.app.config["TESTING"] = True
        self.client = sandbox_app.app.test_client()
        with sandbox_app._rate_limit_lock:
            sandbox_app._rate_limit_store.clear()
        with sandbox_app._detonation_lock:
            sandbox_app._latest_detonations.clear()
        uploads = tempfile.TemporaryDirectory()
        self.addCleanup(uploads.cleanup)
        for override in (
            patch.dict(os.environ, {"THREAT_SANDBOX_UPLOADS": uploads.name}),
            patch.object(sandbox_app, "UPLOADS_DIR", uploads.name),
        ):
            override.start()
            self.addCleanup(override.stop)

    def _get_csrf_token(self) -> str:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        cookie_header = resp.headers.get("Set-Cookie", "")
        for part in cookie_header.split(";"):
            if "ts_csrf_token=" in part:
                return part.split("=", 1)[1].strip()
        return ""

    def test_index_http_vs_https_headers_and_badge(self):
        http_resp = self.client.get("/")
        self.assertEqual(http_resp.status_code, 200)
        body_http = http_resp.get_data(as_text=True)
        self.assertIn("LOCAL HTTP", body_http)
        self.assertNotIn("Strict-Transport-Security", http_resp.headers)
        self.assertIn("X-Content-Type-Options", http_resp.headers)
        self.assertEqual(http_resp.headers.get("X-Frame-Options"), "DENY")

        https_resp = self.client.get("/", headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(https_resp.status_code, 200)
        body_https = https_resp.get_data(as_text=True)
        self.assertIn("HTTPS SECURED", body_https)
        self.assertIn("Strict-Transport-Security", https_resp.headers)

    def test_untrusted_forwarded_proto_is_ignored(self):
        resp = self.client.get(
            "/",
            headers={"X-Forwarded-Proto": "http", "Host": "attacker.example"},
            environ_base={"REMOTE_ADDR": "203.0.113.50"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIsNone(resp.headers.get("Location"))
        self.assertNotIn("; Secure", resp.headers.get("Set-Cookie", ""))
        self.assertNotIn("Strict-Transport-Security", resp.headers)

    def test_socket_logs_are_delivered_only_to_the_requesting_client(self):
        first = sandbox_app.socketio.test_client(sandbox_app.app, flask_test_client=self.client)
        second = sandbox_app.socketio.test_client(sandbox_app.app, flask_test_client=self.client)
        try:
            first_sid = next(
                sid for sid, eio_sid in sandbox_app.socketio.server.manager.rooms["/"][None].items()
                if eio_sid == first.eio_sid
            )
            sandbox_app.emit_status_log("private scan progress", "info", first_sid)
            first_events = first.get_received()
            second_events = second.get_received()
            self.assertTrue(any(e["name"] == "log" for e in first_events))
            self.assertFalse(any(e["name"] == "log" for e in second_events))
        finally:
            first.disconnect()
            second.disconnect()

    def test_websocket_url_scan_result_is_private_to_requesting_client(self):
        first = sandbox_app.socketio.test_client(sandbox_app.app, flask_test_client=self.client)
        second = sandbox_app.socketio.test_client(sandbox_app.app, flask_test_client=self.client)
        try:
            with patch("app._validate_url", return_value=(True, "", "https://example.test")), patch(
                "url_scanner.inspect_url_deep",
                return_value={"status": "success", "url": "https://example.test"},
            ):
                first.emit("start_url_scan", {"target_url": "https://example.test"})
                first_events = []
                for _ in range(50):
                    first_events.extend(first.get_received())
                    if any(e["name"] == "url_analysis_result" for e in first_events):
                        break
                    time.sleep(0.02)
                second_events = second.get_received()
            self.assertTrue(any(e["name"] == "url_analysis_result" for e in first_events))
            self.assertFalse(any(e["name"] == "url_analysis_result" for e in second_events))
        finally:
            first.disconnect()
            second.disconnect()

    def test_rest_url_scan_returns_inspection_result(self):
        token = self._get_csrf_token()
        expected = {"status": "success", "url": "https://example.test", "risk_assessment": {}}
        with patch("app._validate_url", return_value=(True, "", "https://example.test")), patch(
            "url_scanner.inspect_url_deep", return_value=expected
        ):
            response = self.client.post(
                "/api/analyze-url",
                json={"url": "https://example.test", "csrf_token": token},
                headers={"X-CSRF-Token": token},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), expected)

    def test_csrf_protection_blocks_missing_and_invalid_tokens(self):
        resp_missing = self.client.post("/api/analyze-url", json={"url": "https://example.com"})
        self.assertEqual(resp_missing.status_code, 403)

        token = self._get_csrf_token()
        self.assertEqual(len(token), 64)

        resp_invalid = self.client.post(
            "/api/analyze-url",
            json={"url": "https://example.com"},
            headers={"X-CSRF-Token": "0" * 64},
        )
        self.assertEqual(resp_invalid.status_code, 403)

        resp_upload_missing = self.client.post(
            "/upload-file",
            data={"file": (io.BytesIO(b"hello"), "test.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp_upload_missing.status_code, 403)

    def test_client_ip_trusts_proxy_headers_only_from_trusted_proxy(self):
        with sandbox_app.app.test_request_context(
            "/",
            environ_base={"REMOTE_ADDR": "203.0.113.50"},
            headers={"X-Forwarded-For": "198.51.100.77"},
        ):
            self.assertEqual(sandbox_app._get_client_ip(), "203.0.113.50")

        with sandbox_app.app.test_request_context(
            "/",
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
            headers={"X-Forwarded-For": "198.51.100.77"},
        ):
            self.assertEqual(sandbox_app._get_client_ip(), "198.51.100.77")

    def test_ssrf_guard_blocks_internal_and_unsafe_targets(self):
        blocked_urls = [
            "http://127.0.0.1:5000",
            "http://localhost/admin",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "https://user:pass@example.com/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://example.com:22/",
            "https://example.com/" + ("a" * 2050),
        ]
        for url in blocked_urls:
            res = url_scanner.validate_url_for_ssrf(url)
            self.assertFalse(res["valid"], f"Expected SSRF block for {url}")

    def test_ssrf_guard_allows_public_ip_and_domain(self):
        fake_addr = [(2, 1, 6, "", ("93.184.216.34", 443))]
        with patch("url_scanner.socket.getaddrinfo", return_value=fake_addr):
            res = url_scanner.validate_url_for_ssrf("https://example.com")
            self.assertTrue(res["valid"])
            self.assertEqual(res["resolved_ips"], ["93.184.216.34"])

    def test_security_header_grading_scores_accurately(self):
        empty = url_scanner.grade_security_headers({})
        self.assertEqual(empty["score"], 0)
        self.assertEqual(empty["grade"], "F")

        full = url_scanner.grade_security_headers({
            "Strict-Transport-Security": "max-age=63072000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin",
            "Permissions-Policy": "camera=()",
        })
        self.assertEqual(full["score"], 100)
        self.assertEqual(full["grade"], "A+")

    def test_ssl_report_rejects_untrusted_certificate(self):
        direct_tls_untrusted = {
            "has_ssl": True,
            "cert_verified": False,
            "verification_error": "self-signed certificate",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "tls_version": "TLSv1.3",
            "issuer": "Untrusted / Unverified Certificate",
            "subject": "bad.example",
            "not_before": None,
            "not_after": None,
        }
        ssl_report = url_scanner._build_ssl_report(
            is_https=True,
            hostname="bad.example",
            security_details={"validFrom": 1700000000, "validTo": 2200000000},
            direct_tls=direct_tls_untrusted,
            response_headers={},
        )
        self.assertFalse(ssl_report["cert_verified"])
        self.assertFalse(ssl_report["is_valid"])

    def test_get_ssl_cert_details_handles_verification_error(self):
        mock_unverified_sock = MagicMock()
        mock_unverified_sock.__enter__.return_value = mock_unverified_sock
        mock_unverified_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_unverified_sock.version.return_value = "TLSv1.3"

        mock_verified_ctx = MagicMock()
        mock_verified_ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError("self-signed")

        mock_unverified_ctx = MagicMock()
        mock_unverified_ctx.wrap_socket.return_value = mock_unverified_sock

        mock_tcp = MagicMock()
        mock_tcp.__enter__.return_value = mock_tcp

        with (
            patch("url_scanner.socket.create_connection", return_value=mock_tcp),
            patch(
                "url_scanner.ssl.create_default_context",
                side_effect=[mock_verified_ctx, mock_unverified_ctx],
            ),
        ):
            details = url_scanner.get_ssl_cert_details("self-signed.example", 443)
            self.assertTrue(details["has_ssl"])
            self.assertFalse(details["cert_verified"])
            self.assertIn("self-signed", details["verification_error"])

    def test_rate_limiting_triggers_429_with_headers(self):
        token = self._get_csrf_token()
        for _ in range(20):
            resp = self.client.post(
                "/api/analyze-url",
                json={"url": "http://127.0.0.1"},
                headers={"X-CSRF-Token": token},
            )
            self.assertEqual(resp.status_code, 400)

        limited_resp = self.client.post(
            "/api/analyze-url",
            json={"url": "http://127.0.0.1"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(limited_resp.status_code, 429)
        self.assertIn("Retry-After", limited_resp.headers)
        self.assertEqual(limited_resp.headers.get("X-RateLimit-Remaining"), "0")

    def test_upload_validation_and_static_fallback_no_pyinstaller_false_positive(self):
        token = self._get_csrf_token()

        bad_ext = self.client.post(
            "/upload-file",
            data={"file": (io.BytesIO(b"<?php echo 1; ?>"), "shell.php")},
            headers={"X-CSRF-Token": token},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_ext.status_code, 400)

        with tempfile.NamedTemporaryFile(delete=False, suffix=".exe") as tmp:
            tmp.write(b"MZ...pyi-windows-manifest-filename...normal_shutdown_handler...")
            tmp_path = tmp.name
        try:
            tokens, techniques = sandbox_app._extract_static_indicators(tmp_path, "benign_app.exe")
            self.assertEqual(tokens, [])
            self.assertEqual(techniques, [])
        finally:
            os.remove(tmp_path)

        with tempfile.NamedTemporaryFile(delete=False, suffix=".bat") as tmp:
            tmp.write(b"cmd.exe /c vssadmin.exe delete shadows /all /quiet")
            tmp_path = tmp.name
        try:
            tokens, techniques = sandbox_app._extract_static_indicators(tmp_path, "ransom.bat")
            self.assertIn("vssadmin.exe delete shadows", tokens)
            self.assertTrue(any("T1490" in t for t in techniques))
        finally:
            os.remove(tmp_path)

    def test_serve_upload_restricts_extensions_and_traversal(self):
        resp_trav = self.client.get("/uploads/../app.py")
        self.assertIn(resp_trav.status_code, (400, 403, 404))

        resp_exe = self.client.get("/uploads/testing.exe")
        self.assertEqual(resp_exe.status_code, 403)

    def test_snapshot_is_unique_per_scan_and_omitted_on_failure(self):
        target = "http://example.test/"
        address = "93.184.216.34"
        with (
            patch("url_scanner.validate_url_for_ssrf", return_value={"valid": True, "resolved_ips": [address]}),
            patch("url_scanner.get_dns_and_network_info", return_value={
                "primary_ip": address, "all_ips": [address], "reverse_dns": "example.test"
            }),
            patch("url_scanner.async_playwright") as playwright,
        ):
            chromium = playwright.return_value.__aenter__.return_value.chromium
            chromium.executable_path = __file__
            chromium.launch = AsyncMock()
            browser = chromium.launch.return_value
            browser.new_context.return_value.new_cdp_session.return_value.on = MagicMock()
            page = browser.new_context.return_value.new_page.return_value
            page.on = MagicMock()
            page.url = target
            page.goto.return_value = MagicMock(status=200, status_text="OK", headers={}, security_details=None)
            page.evaluate.return_value = {}
            page.screenshot.side_effect = [b"first", b"second", OSError("unavailable")]
            first, second, missing = [
                url_scanner.inspect_url_deep(target, emit_log=lambda *_: None)["visual_snapshot"]
                for _ in range(3)
            ]
            self.assertEqual(page.screenshot.call_count, 3)
            self.assertNotEqual(first["screenshot_url"], second["screenshot_url"])
            self.assertEqual(first["screenshot_url"], "/uploads/" + first["screenshot_filename"])
            self.assertIsNone(missing["screenshot_url"])
            self.assertIsNone(missing["screenshot_filename"])
            self.assertIn("could not save", missing["message"])
            page.goto.side_effect = RuntimeError("unreachable")
            failed = url_scanner.inspect_url_deep(target, emit_log=lambda *_: None)
            self.assertEqual(failed["status"], "error")
            self.assertEqual(page.screenshot.call_count, 3)

    def test_redirects_require_an_approved_public_host_and_port(self):
        with patch("url_scanner.validate_url_for_ssrf", return_value={"valid": True, "resolved_ips": ["8.8.8.8"]}):
            pins = url_scanner._browser_pins("example.test", ["93.184.216.34"])
        self.assertTrue(url_scanner._allowed_hop("https://www.example.test/index.html", pins))
        for url in ("http://127.0.0.1/", "https://elsewhere.test/", "https://example.test:0/",
                    "https://example.test:22/", "https://u:p@example.test/", "file://example.test/a"):
            self.assertFalse(url_scanner._allowed_hop(url, pins))
        with patch("url_scanner.validate_url_for_ssrf", return_value={"valid": False, "resolved_ips": ["10.0.0.1"]}):
            self.assertNotIn("www.example.test", url_scanner._browser_pins("example.test", ["8.8.8.8"]))

    def test_proxy_requires_explicit_host_https_and_trusted_local_endpoint(self):
        env = {"THREAT_SANDBOX_PROXY_HOSTS": "example.test", "HTTPS_PROXY": "http://127.0.0.1:8080"}
        with patch.dict(os.environ, env):
            self.assertEqual(url_scanner._preview_proxy("example.test"), 8080)
            self.assertIsNone(url_scanner._preview_proxy("www.example.test"))
            self.assertIsNone(url_scanner._preview_proxy("example.test.other.test"))
            for endpoint in ("", "http://remote.test:8080", "http://user@127.0.0.1:8090",
                             "http://127.0.0.1:9090/path", "http://127.0.0.1:0"):
                with patch.dict(os.environ, {"HTTPS_PROXY": endpoint}), self.assertRaises(ValueError):
                    url_scanner._preview_proxy("example.test")
            self.assertFalse(url_scanner.validate_url_for_ssrf(env["HTTPS_PROXY"])["valid"])
        pins = {"example.test": "93.184.216.34"}
        self.assertTrue(url_scanner._allowed_hop("https://example.test/", pins, proxy_mode=True))
        for url in ("http://example.test/", "https://example.test:8443/", "https://127.0.0.1/",
                    "https://example.test@127.0.0.1/", "https://other.test/"):
            self.assertFalse(url_scanner._allowed_hop(url, pins, proxy_mode=True))

    def test_proxy_preview_does_not_report_direct_tls_or_hide_http_denial(self):
        host = "example.test"
        ip = "93.184.216.34"
        env = {"THREAT_SANDBOX_PROXY_HOSTS": host, "HTTPS_PROXY": "http://127.0.0.1:8080"}
        with (
            patch.dict(os.environ, env),
            patch("url_scanner.validate_url_for_ssrf", return_value={"valid": True, "resolved_ips": [ip]}),
            patch("url_scanner.get_dns_and_network_info", return_value={
                "primary_ip": ip, "all_ips": [ip], "reverse_dns": host
            }),
            patch("url_scanner.get_ssl_cert_details") as direct_tls,
            patch("url_scanner.async_playwright") as playwright,
        ):
            chromium = playwright.return_value.__aenter__.return_value.chromium
            chromium.executable_path = __file__
            chromium.launch = AsyncMock()
            browser = chromium.launch.return_value
            context = browser.new_context.return_value
            context.new_cdp_session.return_value.on = MagicMock()
            page = context.new_page.return_value
            page.on = MagicMock()
            page.url = "https://example.test/"
            page.goto.return_value = MagicMock(status=403, status_text="Forbidden", headers={}, security_details=None)
            page.evaluate.return_value = {}
            result = url_scanner.inspect_url_deep(page.url, emit_log=lambda *_: None)
            direct_tls.assert_not_called()
            self.assertFalse(browser.new_context.call_args.kwargs["ignore_https_errors"])
            self.assertFalse(browser.new_context.call_args.kwargs["java_script_enabled"])
            self.assertIsNone(result["ssl_certificate"]["cert_verified"])
            self.assertEqual(result["threat_assessment"]["risk_level"], "UNVERIFIED")
            self.assertIn("Access denied", result["visual_snapshot"]["message"])

    def test_asset_blocks_unsafe_requests_before_connect(self):
        with patch("url_scanner.socket.create_connection") as connect:
            for target in ("https://127.0.0.1/style.css", "https://[::1]/image.png",
                           "https://user:pass@example.org/", "http://cdn.test/",
                           "https://cdn.test:8000/", "https://localhost/"):
                with self.subTest(target=target), self.assertRaises(ValueError):
                    url_scanner._public_asset(target, MagicMock())
            for ips in ([], ["8.8.8.8", "10.0.0.1"]):
                with patch("url_scanner.validate_url_for_ssrf", return_value={"valid": True, "resolved_ips": ips}):
                    with self.assertRaises(ValueError):
                        url_scanner._public_asset("https://cdn.test/a.css", MagicMock())
            connect.assert_not_called()

    def test_asset_pins_address_preserves_tls_and_refuses_redirects(self):
        tls = MagicMock()
        with (
            patch("url_scanner.socket.create_connection") as connect,
            patch("url_scanner.http.client.HTTPSConnection") as conn,
            patch("url_scanner.validate_url_for_ssrf", return_value={"valid": True, "resolved_ips": ["8.8.8.8"]}),
        ):
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.getheader.return_value = "identity"
            response.getheaders.return_value = [("Content-Type", "text/css"), ("Set-Cookie", "private")]
            response.read.return_value = b"body { color: blue }"
            url = "https://cdn.test/site.css?v=2"
            headers, body = url_scanner._public_asset(url, tls)
            self.assertEqual(headers, {"content-type": "text/css"})
            self.assertIn(b"blue", body)
            connect.assert_called_once_with(("8.8.8.8", 443), timeout=4)
            self.assertEqual(tls.wrap_socket.call_args.kwargs["server_hostname"], "cdn.test")
            response.status = 302
            with self.assertRaises(ValueError):
                url_scanner._public_asset(url, tls)
            self.assertEqual(connect.call_count, 2)

    @patch.object(sandbox_controller, "GUEST_PASS", "test-only")
    def test_online_snapshot_can_resume_and_rollback_without_touching_other_saved_sessions(self):
        folder = Path(sandbox_app.UPLOADS_DIR)
        config = folder / "fixture.vbox"
        memory = folder / "clean.sav"
        memory.write_bytes(b"placeholder")
        other = folder / "other.sav"
        other.write_bytes(b"unrelated")
        snapshot_id = "71d12898-567a-4595-b3a4-0c10a9ae06fb"
        config.write_text(
            f'<VirtualBox xmlns="urn:test"><Machine currentSnapshot="{{{snapshot_id}}}" '
            f'currentStateModified="false"><Snapshot uuid="{{{snapshot_id}}}" '
            'name="CleanState" stateFile="clean.sav"/></Machine></VirtualBox>', encoding="utf-8"
        )
        saved = (
            OFFLINE_VM.replace("poweroff", "saved")
            + f'\nCurrentSnapshotName="CleanState"\nCurrentSnapshotUUID="{snapshot_id}"'
            + f'\nCfgFile="{config}"\nVMStateFile="{memory}"'
        )
        active = OFFLINE_VM.replace("poweroff", "running")
        with (
            patch.object(sandbox_controller, "VBOXMANAGE_CMD", __file__),
            patch.object(sandbox_controller, "SNAPSHOT_NAME", "CleanState"),
            patch.object(sandbox_controller, "_collect_guest_report", return_value={"executed": False, "error": None}) as collect,
        ):
            # The first job starts Powered Off. The next one begins at the verified rollback.
            for initial in (OFFLINE_VM, saved):
                replies = iter([initial, saved, active, OFFLINE_VM, saved])
                def respond(args, timeout=60):
                    return next(replies) if "showvminfo" in args else ""
                with patch.object(sandbox_controller, "run_cmd", side_effect=respond) as run:
                    result = sandbox_controller.detonate_file(__file__, emit_log=lambda *_: None)
                    self.assertIsNone(result["error"])
                    calls = [call.args[0] for call in run.call_args_list]
                    self.assertEqual(sum(cmd[1] == "startvm" for cmd in calls), 1)
                    self.assertEqual([cmd[-1] for cmd in calls if cmd[1] == "snapshot"],
                                     ["CleanState", snapshot_id] if initial == OFFLINE_VM else [snapshot_id])
            self.assertEqual(collect.call_count, 2)
            for suspect in (saved.replace(str(memory), str(other)), saved.replace("CleanState", "Other"),
                            saved.replace("none", "nat"), saved.replace(snapshot_id, "other-id")):
                with patch.object(sandbox_controller, "run_cmd", return_value=suspect) as run:
                    result = sandbox_controller.detonate_file(__file__, emit_log=lambda *_: None)
                    self.assertFalse(result["executed"])
                    self.assertEqual(run.call_count, 1)
            self.assertEqual(collect.call_count, 2)

    @patch.object(sandbox_controller, "GUEST_PASS", "test-only")
    def test_interrupted_guest_requires_a_launch_receipt_and_warns_on_failed_restore(self):
        sample = os.path.join(sandbox_app.UPLOADS_DIR, "fixture.txt")
        with open(sample, "w", encoding="utf-8") as fixture:
            fixture.write("harmless test")
        restores = []

        def fake_run_cmd(args, timeout=60):
            if "showvminfo" in args:
                return OFFLINE_VM
            if "snapshot" in args:
                restores.append(args)
                return "" if len(restores) == 1 else "ERROR: unavailable"
            if "echo" in args:
                return "ready"
            if "run" in args:
                return "ERROR: guest stopped\n[PROCESS-SPAWN] fixture.txt (PID: 345)"
            if "copyfrom" in args:
                return "ERROR: guest stopped"
            return ""

        with (
            patch.object(sandbox_controller, "VBOXMANAGE_CMD", __file__),
            patch.object(sandbox_controller, "run_cmd", side_effect=fake_run_cmd),
            patch("sandbox_controller.time.sleep"),
        ):
            result = sandbox_controller.detonate_file(sample, emit_log=lambda *_: None)
        self.assertTrue(result["executed"])
        self.assertTrue(result["guest_disrupted"])
        self.assertIn("rollback unverified", result["error"])
        self.assertEqual(len(restores), 2)
        with open(result["report_path"], encoding="utf-8") as report:
            self.assertIn("Cause unconfirmed", report.read())

    @patch.object(sandbox_controller, "GUEST_PASS", "test-only")
    def test_unsafe_vm_or_failed_snapshot_never_boots(self):
        for outcomes in (
            ["ERROR: E_ACCESSDENIED"], ['VMState="running"'], ['VMState="saved"'],
            [OFFLINE_VM.replace("none", "nat")], [OFFLINE_VM + '\nnic2="bridged"'],
            [OFFLINE_VM + '\nSharedFolderNameMachineMapping1="home"'],
            [OFFLINE_VM.replace("disabled", "bidirectional")],
            [OFFLINE_VM, "ERROR: snapshot missing"], [OFFLINE_VM, "TIMEOUT: restore"],
            [OFFLINE_VM, "", OFFLINE_VM.replace("none", "nat")],
        ):
            with (
                self.subTest(outcomes=outcomes),
                patch.object(sandbox_controller, "VBOXMANAGE_CMD", __file__),
                patch.object(sandbox_controller, "run_cmd", side_effect=outcomes) as run,
            ):
                result = sandbox_controller.detonate_file(__file__, emit_log=lambda *_: None)
                self.assertFalse(result["executed"])
                self.assertTrue(result["error"])
                self.assertTrue(all(call.args[0][1] in {"showvminfo", "snapshot"} for call in run.call_args_list))

    def test_missing_guest_password_skips_virtualbox(self):
        with (
            patch.object(sandbox_controller, "GUEST_PASS", ""),
            patch("sandbox_controller.run_cmd") as run_cmd,
        ):
            result = sandbox_controller.detonate_file(__file__, emit_log=lambda *_: None)
            run_cmd.assert_not_called()
            self.assertFalse(result["executed"])
            self.assertIn("VBOX_GUEST_PASS", result["error"])

    @patch.object(sandbox_controller, "GUEST_PASS", "test-only")
    def test_sandbox_controller_does_not_fabricate_malicious_on_copyfrom_failure(self):
        with tempfile.NamedTemporaryFile(dir=sandbox_app.UPLOADS_DIR, delete=False, suffix=".txt") as tmp:
            tmp.write(b"harmless text")
            sample_path = tmp.name

        expected_report = os.path.join(
            sandbox_app.UPLOADS_DIR, f"report_{os.path.basename(sample_path)}.txt"
        )

        def fake_run_cmd(args, timeout=60):
            if "copyfrom" in args:
                return "ERROR: Guest file not found"
            if "showvminfo" in args:
                return OFFLINE_VM
            if "echo" in args:
                return "ready"
            return ""

        real_exists = os.path.exists

        def selective_exists(path):
            if path == sandbox_controller.VBOXMANAGE_CMD:
                return True
            return real_exists(path)

        with (
            patch("sandbox_controller.os.path.exists", side_effect=selective_exists),
            patch("sandbox_controller.time.sleep", return_value=None),
            patch("sandbox_controller.run_cmd", side_effect=fake_run_cmd),
        ):
            res = sandbox_controller.detonate_file(sample_path, emit_log=lambda *_: None)
            self.assertFalse(res["executed"])
            self.assertIn("did not confirm", res["error"])
            self.assertIsNone(res["report_path"])
            self.assertFalse(real_exists(expected_report))

    @patch.object(sandbox_controller, "GUEST_PASS", "test-only")
    def test_sandbox_controller_merges_agent_and_ps_logs(self):
        with tempfile.NamedTemporaryFile(dir=sandbox_app.UPLOADS_DIR, delete=False, suffix=".bat") as tmp:
            tmp.write(b"echo hello")
            sample_path = tmp.name

        expected_report = os.path.join(
            sandbox_app.UPLOADS_DIR, f"report_{os.path.basename(sample_path)}.txt"
        )

        real_exists = os.path.exists

        def selective_exists(path):
            if path == sandbox_controller.VBOXMANAGE_CMD:
                return True
            return real_exists(path)

        def fake_run_cmd(args, timeout=60):
            if "showvminfo" in args:
                return OFFLINE_VM
            if "echo" in args:
                return "ready"
            if "copyfrom" in args:
                guest_src, host_dst = args[-2:]
                if guest_src.endswith("behavior_log.txt") and "ps_" not in guest_src:
                    with open(host_dst, "w", encoding="utf-8") as fh:
                        fh.write("[PROCESS-SPAWN] cmd.exe\n[SECURITY-ALERT] T1059\n")
                elif guest_src.endswith("ps_behavior_log.txt"):
                    with open(host_dst, "w", encoding="utf-8") as fh:
                        fh.write(f"[PROCESS-SPAWN] {os.path.basename(sample_path)} (PID: 345)\n"
                                 "[PROCESS-SPAWN] test.exe\n[BEHAVIORAL-SUMMARY-TOKENS] cmd.exe\n")
                return ""
            return ""

        with (
            patch("sandbox_controller.os.path.exists", side_effect=selective_exists),
            patch("sandbox_controller.time.sleep", return_value=None),
            patch("sandbox_controller.run_cmd", side_effect=fake_run_cmd),
        ):
            res = sandbox_controller.detonate_file(sample_path, emit_log=lambda *_: None)
            self.assertTrue(res["executed"])
            self.assertEqual(res["report_path"], expected_report)
            with open(expected_report, "r", encoding="utf-8") as fh:
                merged = fh.read()
            self.assertIn("T1059", merged)
            self.assertIn("test.exe", merged)

    def _upload_and_poll(self, filename, content):
        response = self.client.post(
            "/upload-file",
            data={"malware_file": (io.BytesIO(content), filename)},
            headers={"X-CSRF-Token": self._get_csrf_token()},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        receipt = response.get_json()
        stored_name = receipt["stored_filename"]
        for _ in range(100):
            result = self.client.get(f"/api/detonation-result/{stored_name}").get_json()
            if result["status"] != "pending":
                self.assertEqual(result["status"], "completed", result)
                self.assertEqual(result["sha256"], receipt["sha256"])
                return result
            time.sleep(0.05)
        self.fail("No result received for the test upload")

    @patch.object(sandbox_app, "STATIC_ONLY_ANALYSIS", True)
    def test_upload_file_and_poll_static_fallback_end_to_end(self):
        with patch("sandbox_controller.detonate_file") as guest:
            result = self._upload_and_poll("benign_note.txt", b"hello benign sample")
            guest.assert_not_called()
        self.assertEqual(result["analysis_mode"], "static_fallback")
        self.assertEqual(result["classification"]["prediction"], "BENIGN")
        self.assertEqual(self.client.get("/uploads/" + result["stored_filename"]).status_code, 403)
        with self.client.get(result["report_url"]) as report:
            self.assertEqual(report.status_code, 200)
            self.assertIn(b"Static heuristic fallback", report.data)
        self.assertEqual(len(os.listdir(sandbox_app.UPLOADS_DIR)), 2)

    @patch.object(sandbox_app, "STATIC_ONLY_ANALYSIS", False)
    def test_guest_report_is_served_without_a_duplicate(self):
        def fake_guest(path, emit_log):
            report = os.path.join(sandbox_app.UPLOADS_DIR, f"report_{os.path.basename(path)}.txt")
            with open(report, "w", encoding="utf-8") as handle:
                handle.write("[PROCESS-SPAWN] notepad.exe")
            return {"executed": True, "report_path": report}

        with patch("sandbox_controller.detonate_file", side_effect=fake_guest):
            result = self._upload_and_poll("note.txt", b"hello")
        self.assertEqual(result["analysis_mode"], "dynamic_vm")
        name = result["stored_filename"]
        self.assertCountEqual(os.listdir(sandbox_app.UPLOADS_DIR), [name, f"report_{name}.txt"])
        with self.client.get(result["report_url"]) as report:
            self.assertEqual(report.data, b"[PROCESS-SPAWN] notepad.exe")

    @patch.object(sandbox_app, "STATIC_ONLY_ANALYSIS", True)
    def test_unreadable_static_input_is_inconclusive(self):
        with patch("app._extract_static_indicators", side_effect=OSError("unavailable")):
            result = self._upload_and_poll("example.txt", b"hello")
        self.assertTrue(result["static_check_failed"])
        self.assertEqual(result["classification"]["prediction"], "UNKNOWN")
        self.assertNotIn("no_static_indicators", result["telemetry"]["raw_log"])

    @patch.object(sandbox_app, "STATIC_ONLY_ANALYSIS", True)
    def test_no_recognized_features_does_not_imply_benign(self):
        model = MagicMock()
        vectorizer = MagicMock()
        vectorizer.transform.return_value.nnz = 0
        model.named_steps = {"features": vectorizer}
        with (
            patch.object(sandbox_app, "ml_model", model),
            patch.object(sandbox_app, "_extract_static_indicators", return_value=(["unfamiliar"], [])),
        ):
            result = self._upload_and_poll("example.txt", b"hello")
        self.assertEqual(result["classification"]["prediction"], "UNKNOWN")
        self.assertTrue(result["classification"]["no_known_features"])
        model.predict.assert_not_called()
        model.predict_proba.assert_not_called()

    def test_ml_model_distinguishes_benign_and_malicious_telemetry(self):
        self.assertIsNotNone(sandbox_app.ml_model)
        benign_pred = int(sandbox_app.ml_model.predict(["notepad.exe calc.exe"])[0])
        mal_pred = int(
            sandbox_app.ml_model.predict(["cmd.exe vssadmin.exe delete shadows /all /quiet"])[0]
        )
        self.assertEqual(benign_pred, 0)
        self.assertEqual(mal_pred, 1)

    def test_ember2024_pe_model_and_feature_extractor(self):
        import numpy as np
        import pe_features

        self.assertIsNotNone(sandbox_app.ember_booster)
        non_pe_vec, non_pe_summ = pe_features.extract_pe_features_from_bytes(b"plain text file")
        self.assertIsNone(non_pe_vec)
        self.assertFalse(non_pe_summ["is_pe"])

        # Synthetic minimal EMBER record vectorization check
        sample_vec = pe_features.vectorize_ember_record({
            "histogram": [10] * 256,
            "byteentropy": [5] * 256,
            "strings": {"numstrings": 12, "avlength": 8.5, "printabledist": [1] * 96, "printables": 96, "entropy": 4.2, "string_counts": {"http": 1}},
            "general": {"size": 4096, "entropy": 5.5, "is_pe": 1, "start_bytes": [77, 90, 144, 0]},
            "header": {"coff": {"machine": "IMAGE_FILE_MACHINE_AMD64", "number_of_sections": 3, "characteristics": ["EXECUTABLE_IMAGE"]}, "optional": {"subsystem": "IMAGE_SUBSYSTEM_WINDOWS_CUI", "dll_characteristics": ["NX_COMPAT"]}, "dos": {"e_magic": 23117}},
            "section": {"entry": ".text", "sections": [{"name": ".text", "size": 1024, "entropy": 5.2, "vsize": 1000, "size_ratio": 0.25, "vsize_ratio": 0.98, "props": ["CNT_CODE", "MEM_EXECUTE", "MEM_READ"]}], "overlay": {"size": 0, "size_ratio": 0.0, "entropy": 0.0}},
            "imports": {"KERNEL32.dll": ["GetCurrentProcessId", "ExitProcess"]},
            "exports": [],
            "datadirectories": [{"has_relocs": 1, "has_dynamic_relocs": 0}],
            "authenticode": {"num_certs": 1},
            "pefilewarnings": [],
            "richheader": [],
        })
        self.assertEqual(sample_vec.shape, (pe_features.FEATURE_DIM,))
        self.assertEqual(sample_vec.dtype, np.float32)
        self.assertTrue(np.all(np.isfinite(sample_vec)))
        prob = float(sandbox_app.ember_booster.predict(sample_vec.reshape(1, -1))[0])
        self.assertGreaterEqual(prob, 0.0)
        self.assertLessEqual(prob, 1.0)

        # If running on Windows with cmd.exe available, verify live PE extraction + EMBER2024 inference
        cmd_exe = r"C:\Windows\System32\cmd.exe"
        if os.path.exists(cmd_exe):
            res = sandbox_app._classify_pe_artifact(cmd_exe)
            self.assertIsNotNone(res)
            self.assertTrue(res["is_pe"])
            self.assertEqual(res["prediction"], "BENIGN")
            self.assertEqual(res["label"], 0)

    def test_upload_pe_binary_end_to_end_uses_ember2024_classifier(self):
        cmd_exe = r"C:\Windows\System32\cmd.exe"
        if not os.path.exists(cmd_exe):
            self.skipTest("Windows cmd.exe not present")

        with open(cmd_exe, "rb") as fh:
            pe_bytes = fh.read()

        with (
            patch.object(sandbox_app, "STATIC_ONLY_ANALYSIS", False),
            patch("sandbox_controller.detonate_file", return_value={
                "executed": False, "report_path": None, "error": "Mocked offline VM"
            }),
        ):
            result = self._upload_and_poll("cmd_copy.exe", pe_bytes)
        self.assertEqual(result["analysis_mode"], "ember_pe_static")
        self.assertEqual(result["classification"]["prediction"], "BENIGN")
        self.assertEqual(result["classification"]["model_source"], "EMBER2024_Win64_LightGBM")
        self.assertTrue(result["pe_analysis"]["is_pe"])


if __name__ == "__main__":
    unittest.main()
