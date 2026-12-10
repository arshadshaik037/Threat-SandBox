"""Automated unit and integration tests for Threat Sandbox."""

import io
import os
import ssl
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import app as sandbox_app
import sandbox_controller
import url_scanner


class ThreatSandboxTests(unittest.TestCase):
    def setUp(self):
        sandbox_app.app.config["TESTING"] = True
        self.client = sandbox_app.app.test_client()
        with sandbox_app._rate_limit_lock:
            sandbox_app._rate_limit_store.clear()
        with sandbox_app._detonation_lock:
            sandbox_app._latest_detonations.clear()
        self._created_uploads: list[str] = []

    def tearDown(self):
        for path in self._created_uploads:
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass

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
                import time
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

    def test_sandbox_controller_does_not_fabricate_malicious_on_copyfrom_failure(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as tmp:
            tmp.write(b"harmless text")
            sample_path = tmp.name

        expected_report = os.path.join(
            sandbox_app.BASE_DIR, "uploads", f"report_{os.path.basename(sample_path)}.txt"
        )
        self._created_uploads.extend([sample_path, expected_report])

        def fake_run_cmd(args, timeout=60):
            if "copyfrom" in args:
                return "ERROR: Guest file not found"
            if "showvminfo" in args:
                return 'VMState="running"'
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
            self.assertIsNone(res["report_path"])
            self.assertFalse(real_exists(expected_report))

    def test_sandbox_controller_merges_agent_and_ps_logs(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bat") as tmp:
            tmp.write(b"echo hello")
            sample_path = tmp.name

        expected_report = os.path.join(
            sandbox_app.BASE_DIR, "uploads", f"report_{os.path.basename(sample_path)}.txt"
        )
        self._created_uploads.extend([sample_path, expected_report])

        real_exists = os.path.exists

        def selective_exists(path):
            if path == sandbox_controller.VBOXMANAGE_CMD:
                return True
            return real_exists(path)

        def fake_run_cmd(args, timeout=60):
            if "copyfrom" in args:
                guest_src = args[4]
                host_dst = args[5]
                if guest_src.endswith("behavior_log.txt") and "ps_" not in guest_src:
                    with open(host_dst, "w", encoding="utf-8") as fh:
                        fh.write("[PROCESS-SPAWN] cmd.exe\n[SECURITY-ALERT] T1059\n")
                elif guest_src.endswith("ps_behavior_log.txt"):
                    with open(host_dst, "w", encoding="utf-8") as fh:
                        fh.write("[PROCESS-SPAWN] test.exe\n[BEHAVIORAL-SUMMARY-TOKENS] cmd.exe\n")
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

    def test_upload_file_and_poll_static_fallback_end_to_end(self):
        token = self._get_csrf_token()
        with patch(
            "sandbox_controller.detonate_file",
            return_value={"executed": False, "report_path": None, "guest_disrupted": False, "error": "Mocked offline VM"},
        ):
            resp = self.client.post(
                "/upload-file",
                data={"malware_file": (io.BytesIO(b"hello benign sample"), "benign_note.txt")},
                headers={"X-CSRF-Token": token},
                content_type="multipart/form-data",
            )
            self.assertEqual(resp.status_code, 200)
            payload = resp.get_json()
            stored_name = payload["stored_filename"]
            sha256 = payload["sha256"]
            self._created_uploads.extend([
                os.path.join(sandbox_app.UPLOADS_DIR, stored_name),
                os.path.join(sandbox_app.UPLOADS_DIR, f"report_{stored_name}.txt"),
            ])

            import time
            result = None
            for _ in range(30):
                poll = self.client.get(f"/api/detonation-result/{stored_name}").get_json()
                if poll.get("status") == "completed":
                    result = poll
                    break
                time.sleep(0.05)

            self.assertIsNotNone(result)
            self.assertEqual(result["analysis_mode"], "static_fallback")
            self.assertEqual(result["sha256"], sha256)
            self.assertEqual(result["classification"]["prediction"], "BENIGN")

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

        token = self._get_csrf_token()
        with patch(
            "sandbox_controller.detonate_file",
            return_value={"executed": False, "report_path": None, "guest_disrupted": False, "error": "Mocked offline VM"},
        ):
            resp = self.client.post(
                "/upload-file",
                data={"malware_file": (io.BytesIO(pe_bytes), "cmd_copy.exe")},
                headers={"X-CSRF-Token": token},
                content_type="multipart/form-data",
            )
            self.assertEqual(resp.status_code, 200)
            payload = resp.get_json()
            stored_name = payload["stored_filename"]
            self._created_uploads.extend([
                os.path.join(sandbox_app.UPLOADS_DIR, stored_name),
                os.path.join(sandbox_app.UPLOADS_DIR, f"report_{stored_name}.txt"),
            ])

            import time
            result = None
            for _ in range(50):
                poll = self.client.get(f"/api/detonation-result/{stored_name}").get_json()
                if poll.get("status") == "completed":
                    result = poll
                    break
                time.sleep(0.05)

            self.assertIsNotNone(result)
            self.assertEqual(result["analysis_mode"], "ember_pe_static")
            self.assertEqual(result["classification"]["prediction"], "BENIGN")
            self.assertEqual(result["classification"]["model_source"], "EMBER2024_Win64_LightGBM")
            self.assertIsNotNone(result["pe_analysis"])
            self.assertTrue(result["pe_analysis"]["is_pe"])


if __name__ == "__main__":
    unittest.main()
