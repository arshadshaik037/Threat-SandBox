"""Windows lab dashboard. The public server never imports this launcher."""

import argparse
import os
from pathlib import Path

import sandbox_controller


HOST = "127.0.0.1"
PORT = 5050
ORIGIN = f"http://{HOST}:{PORT}"


def serve():
    for name in ("VM_QUEUE_OPERATOR_SHA256", "VM_QUEUE_WORKER_SHA256"):
        os.environ[name] = ""
    # Keep local samples and reports separate from the public tunnel's uploads.
    os.environ["THREAT_SANDBOX_UPLOADS"] = str(
        Path(os.environ["LOCALAPPDATA"]) / "ThreatSandbox" / "vm-uploads"
    )
    os.environ["ALLOWED_ORIGINS"] = ORIGIN
    os.environ["TRUST_PROXY"] = "false"
    os.environ["TRUSTED_PROXIES"] = ""
    from flask import request
    from app import app, socketio

    app.config["TRUSTED_HOSTS"] = [HOST]

    @app.before_request
    def local_only():
        if (request.remote_addr != HOST or request.host != f"{HOST}:{PORT}"
                or any(key in request.headers for key in ("Forwarded", "X-Forwarded-For", "X-Forwarded-Host"))
                or request.headers.get("Origin", ORIGIN) != ORIGIN):
            return {"status": "error", "message": "Open the local VM dashboard directly."}, 403

    print(f"Open {ORIGIN} on this PC. Press Ctrl+C to stop the dashboard.")
    socketio.run(app, host=HOST, port=PORT, debug=False, allow_unsafe_werkzeug=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Only read the local VM settings.")
    args = parser.parse_args(argv)
    problem = sandbox_controller.check_local_vm()
    if problem:
        print(f"[BLOCKED] {problem}")
        return 1
    print("[OK] Local auto mode, VM access, current isolation settings and snapshot name checked.")
    print("No VM was started. Guest login and snapshot rollback remain untested.")
    if not args.check:
        serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
