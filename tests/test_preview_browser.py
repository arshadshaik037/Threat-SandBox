"""Offline Chromium smoke test. Set TEST_PREVIEW_BROWSER=1 to run locally."""

import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from urllib.parse import urlsplit

from playwright.async_api import BrowserContext
from playwright.sync_api import sync_playwright

import app
import url_scanner


@unittest.skipUnless(os.environ.get("TEST_PREVIEW_BROWSER") == "1", "Requires installed Chromium")
class PreviewBrowserTests(unittest.TestCase):
    def test_cross_host_assets_dashboard_and_lightbox(self):
        # Keep the renderer, dashboard, Flask routes, CSRF and PNG storage real.
        # Only simulate the network origins. No private URL is added to the scanner allowlist.
        target = "http://page.test/"
        public_ip = "93.184.216.34"
        document = """
            <link rel="stylesheet" href="https://assets.test/site.css">
            <title>Asset test</title>
            <h1>Preview test</h1>
            <img src="https://assets.test/image.svg">
            <script>
              onload = () => document.title = 'Image width ' + document.images[0].naturalWidth;
            </script>
        """
        assets = {
            "https://assets.test/site.css": ({"content-type": "text/css"}, b"body{background:#174569}"),
            "https://assets.test/image.svg": ({"content-type": "image/svg+xml"},
                b'<svg xmlns="http://www.w3.org/2000/svg" width="42" height="22"/>'),
        }
        route_method = BrowserContext.route

        async def install_fixture(context, pattern, handler):
            async def route_request(route):
                if route.request.url == target:
                    await route.fulfill(content_type="text/html", body=document)
                else:
                    await handler(route)
            await route_method(context, pattern, route_request)

        def check(url):
            return {"valid": url == target, "reason": "Test address rejected", "resolved_ips": [public_ip]}

        client = app.app.test_client()
        errors = []
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"THREAT_SANDBOX_UPLOADS": tmp}),
            patch.object(app, "UPLOADS_DIR", tmp),
            patch.object(BrowserContext, "route", install_fixture),
            patch.object(url_scanner, "_public_asset", side_effect=lambda url, tls: assets[url]) as fetch,
            patch.object(url_scanner, "validate_url_for_ssrf", side_effect=check),
            patch.object(url_scanner, "get_dns_and_network_info", return_value={
                "primary_ip": public_ip, "all_ips": [public_ip], "reverse_dns": "page.test",
            }),
            ThreadPoolExecutor(max_workers=1) as server,
            sync_playwright() as pw,
        ):
            def dispatch(req):
                path = urlsplit(req.url).path
                if path == "/static/js/socket.io.min.js":
                    return 200, "application/javascript", b""  # Exercise REST fallback.
                def handle():
                    with client.open(path, method=req.method, data=req.post_data_buffer,
                                     headers=req.headers) as res:
                        return res.status_code, res.content_type, res.get_data()
                return server.submit(handle).result(timeout=45)

            def serve(route):
                if urlsplit(route.request.url).hostname != "dashboard.test":
                    route.abort()
                    return
                code, mime, body = dispatch(route.request)
                route.fulfill(status=code, content_type=mime, body=body)

            browser = pw.chromium.launch(**url_scanner._chromium_options(pw.chromium.executable_path))
            page = browser.new_page()
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.route("**/*", serve)
            page.goto("https://dashboard.test/")
            page.fill("#targetUrlInput", target)
            page.click("#scanBtn")
            page.wait_for_selector("#screenshotImg:visible", timeout=45000)
            page.wait_for_function("document.querySelector('#screenshotImg').naturalWidth === 1280")
            self.assertEqual(page.inner_text("#domTitle"), "Image width 42")
            self.assertEqual(fetch.call_count, 2)
            pixel = page.eval_on_selector("#screenshotImg", """image => {
                const ctx = document.createElement('canvas').getContext('2d');
                ctx.drawImage(image, 0, 0);
                return [...ctx.getImageData(1, 1, 1, 1).data];
            }""")
            self.assertEqual(pixel, [23, 69, 105, 255])
            page.click("#screenshotPreviewBox")
            page.wait_for_function("document.querySelector('#lightboxImg').naturalHeight === 800")
            page.click("#closeLightboxBtn")
            page.fill("#targetUrlInput", "https://rejected.test/")
            page.click("#scanBtn")
            page.wait_for_selector("#urlNotice:visible")
            self.assertIn("rejected", page.inner_text("#urlNotice"))
            self.assertFalse(page.is_visible("#screenshotImg"))
            self.assertEqual(errors, [])
            browser.close()
