"""Check the private queue and process only locally selected, approved Windows files."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

import sandbox_controller as controller
from vm_keys import read_keys


class WorkerStop(RuntimeError):
    """A claim may have reached Railway. Stop until the operator checks the job."""


def _event(event, error=None):
    """Record fixed event names and exception types only, never inputs or credentials."""
    if "LOCALAPPDATA" not in os.environ:
        return
    try:
        log = Path(os.environ["LOCALAPPDATA"]) / "ThreatSandbox" / "worker.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("a", encoding="utf-8") as stream:
            suffix = " " + type(error).__name__ if error is not None else ""
            stream.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {event}{suffix}\n")
    except OSError:
        pass


def _choose_file():
    """Open a selection dialog only. The host never launches the selected file."""
    try:
        import tkinter as tk
        from tkinter.filedialog import askopenfilename
        root = tk.Tk()
        try:
            root.withdraw()
            return askopenfilename(parent=root, title="Choose the .exe matching the queued job",
                                   filetypes=[("Windows executable", "*.exe")])
        finally:
            root.destroy()
    except Exception as exc:
        _event("file_picker_unavailable", exc)
        print("The file picker is unavailable. Paste the full file path instead.")
        return ""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class QueueClient:
    def __init__(self, keys):
        self.origin = keys["origin"]
        self.key = keys["worker"]
        self.opener = urllib.request.build_opener(NoRedirect())

    def post(self, route, body):
        req = urllib.request.Request(self.origin + "/api/vm/" + route, json.dumps(body).encode(),
                                     {"Content-Type": "application/json", "Authorization": "Bearer " + self.key})
        try:
            with self.opener.open(req, timeout=15) as response:
                if response.status != 200 or response.headers.get_content_type() != "application/json":
                    raise ValueError("Unexpected response from the queue.")
                data = json.loads(response.read(4096))
                if not isinstance(data, dict):
                    raise ValueError("Invalid queue response.")
                return data
        except urllib.error.HTTPError as exc:
            _event(f"queue_http_{exc.code}")
            raise ValueError(f"Queue refused the request (HTTP {exc.code}). Check the job and key.") from None


class Heartbeat:
    """Send only a fixed stage and optional job lease. Never block guest rollback on HTTPS."""

    def __init__(self, client):
        self.client = client
        self.payload = {"phase": "blocked"}
        self.status = "Connecting to the queue. Press Enter to refresh the status."
        self.changed = threading.Event()
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def stage(self, phase, job=None, lease=None):
        self.payload = {"phase": phase, **({"id": job, "lease": lease} if job else {})}
        self.changed.set()

    def _run(self):
        previous = None
        while not self.stopped.is_set():
            self.changed.clear()
            payload = self.payload
            try:
                reply = self.client.post("heartbeat", payload)
                pending = reply["pending"]
                if type(pending) is not int or not 0 <= pending <= 20:
                    raise ValueError("Invalid pending count.")
                # Only the main thread owns the console. A heartbeat must never
                # print over a path or approval that the operator is typing.
                self.status = f"Queue connected. Pending requests: {pending}."
                previous = "online"
            except (OSError, ValueError, KeyError) as exc:
                if previous != "offline":
                    _event("heartbeat_unavailable", exc)
                    self.status = "Queue unreachable. Retrying every 15 seconds. Check the service and keys."
                previous = "offline"
            self.changed.wait(15)

    def close(self):
        self.stopped.set()
        self.changed.set()
        self.thread.join(timeout=16)
        try:
            self.client.post("heartbeat", {"phase": "offline"})
        except (OSError, ValueError):
            pass  # The dashboard marks a stale worker offline after 60 seconds.


def classify_guest(log):
    """Use the local behavioral model only on a complete, recognized token stream."""
    tokens = re.findall(r"^\[BEHAVIORAL-SUMMARY-TOKENS\][ \t]+([^\r\n]+)", log, re.M)
    if not tokens:
        return {}
    try:
        import joblib
        model = joblib.load(Path(__file__).resolve().with_name("malware_model.pkl"))
        features = model.named_steps["features"]
        sample = [tokens[-1].strip()]
        if not features.transform(sample).nnz:
            return {}
        label = int(model.predict(sample)[0])
        probability = float(model.predict_proba(sample)[0][list(model.classes_).index(label)])
        if label in (0, 1) and 0 <= probability <= 1:
            return {"prediction": "MALICIOUS" if label else "BENIGN", "confidence": round(probability * 100, 1)}
    except Exception as exc:
        print(f"Behavioral model unavailable ({type(exc).__name__}).")
    return {}


def summarize(result):
    launched = bool(result.get("executed"))
    restored = bool(result.get("rollback_verified"))
    interrupted = bool(result.get("guest_disrupted"))
    error = (result.get("error") or "").lower()
    count = 0
    log = ""
    if launched and result.get("report_path"):
        with open(result["report_path"], encoding="utf-8", errors="replace") as report:
            log = report.read(2**21)
            count = len(set(re.findall(r"^\[PROCESS-SPAWN\] (.+)$", log, re.M)))
    if "rollback unverified" in error:
        reason = "rollback"
    elif launched:
        reason = "incomplete" if interrupted or error or not restored else "ok"
    elif "guest login" in error:
        reason = "guest_login"
    elif "transfer" in error:
        reason = "transfer"
    elif "guest additions" in error or "readiness" in error:
        reason = "guest_service"
    elif "did not confirm" in error:
        reason = "unconfirmed"
    else:
        reason = "preflight"
    score = classify_guest(log) if reason == "ok" else {}
    return {"launched": launched, "disrupted": interrupted, "rollback_verified": restored,
            "process_count": count, "reason": reason, **score}


def confirm_job(job, ask):
    """Require a matching local approval even if the connection is interrupted."""
    code = job[:8]
    for _ in range(3):
        answer = ask(f"Type {code} here and press Enter to approve this job, or Enter alone to cancel > ").strip()
        if not answer:
            return False
        if answer.lower() == code:
            return True
        print("That code does not match the job ID.")
    return False


def process_one(client, path, ask=input, heartbeat=None):
    if path.suffix.lower() != ".exe" or not path.is_file() or path.is_symlink():
        raise ValueError("Choose a regular local .exe file.")
    if not 0 < path.stat().st_size <= 50 * 1024 * 1024:
        raise ValueError("Choose an executable up to 50 MiB.")
    problem = controller.check_local_vm()
    if problem:
        raise ValueError(problem)
    # Only the local operator chooses bytes. No path, command or download comes from the queue.
    with tempfile.TemporaryDirectory(prefix="threat-vm-") as tmp:
        staged = Path(tmp) / (secrets.token_hex(16) + ".exe")
        data = path.read_bytes()
        if not data.startswith(b"MZ") or len(data) > 50 * 1024 * 1024:
            raise ValueError("Invalid Windows executable.")
        sample = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        job = client.post("match", sample).get("id")
        if not isinstance(job, str) or not re.fullmatch(r"[0-9a-f]{32}", job):
            _event("no_matching_job")
            raise ValueError("No pending request matches this file. Check the private queue.")
        _event("matched_waiting_for_approval")
        if heartbeat:
            heartbeat.stage("waiting")
        print(f"Job {job}\nFile {path.name!r}\nSHA-256 {sample['sha256']}")
        print(f"Only approve your own request. This restores {controller.VM_NAME} to "
              f"{controller.SNAPSHOT_NAME} and discards later guest changes.")
        if not confirm_job(job, ask):
            _event("approval_cancelled")
            print("No job claimed. No VM started.")
            return
        staged.write_bytes(data)
        del data
        try:
            lease = client.post(f"jobs/{job}/claim", sample).get("lease")
        except (OSError, ValueError) as exc:
            _event("claim_unconfirmed", exc)
            raise WorkerStop("Claim unconfirmed. No guest started. Check the job status before retrying.") from None
        if not isinstance(lease, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", lease):
            raise WorkerStop("No valid job lease. Check the queue before trying again.")
        _event("claimed")
        print("Job claimed. Checking the isolated VM and its snapshot...", flush=True)
        def progress(phase):
            if heartbeat:
                heartbeat.stage(phase, job, lease)

        try:
            progress("preparing")
            result = controller.detonate_file(str(staged), emit_phase=progress)
            if result.get("executed"):
                progress("classifying")
            summary = summarize(result)
            if result.get("report_path"):
                print("Local guest report:", result["report_path"])
        except Exception as exc:
            _event("controller_exception", exc)
            print(f"Local controller error ({type(exc).__name__}). Inspect the guest before reuse.")
            summary = dict(summarize({}), reason="controller")
        print("Local outcome:", summary)
        for attempt in range(3):
            try:
                client.post(f"jobs/{job}/finish", {"lease": lease, "result": summary})
                print("Summary sent. Refresh the private queue to check the result.")
                return summary
            except (OSError, ValueError) as exc:
                if attempt == 2:
                    _event("report_delivery_unconfirmed", exc)
                    raise WorkerStop("Report delivery unconfirmed. Inspect the local result before retrying.") from None
                time.sleep(2)


def run_worker(client, sample=None):
    local = Heartbeat(client)
    problem = controller.check_local_vm()
    local.stage("blocked" if problem else "available")
    _event("vm_check_blocked" if problem else "worker_started")
    local.thread.start()
    try:
        if sample is not None:
            if problem:
                raise ValueError(problem)
            return process_one(client, sample, heartbeat=local)
        print("Watching the queue. Type F to browse, or paste the full .exe path.")
        print("The guest will only start after you approve a matching request.")
        while True:
            print(local.status)
            if problem:
                print(problem)
            else:
                print("VirtualBox preflight passed. Select the file matching your private request.")
            selected = input("\nF to browse | local .exe path | Enter to recheck | Q to quit > ").strip()
            if selected.lower() == "q":
                break
            if selected.lower() == "f":
                selected = _choose_file()
            elif len(selected) > 1 and selected[0] in ("'", '"') and selected[-1] == selected[0]:
                selected = selected[1:-1]
            if selected:
                try:
                    outcome = process_one(client, Path(selected), heartbeat=local)
                except (OSError, ValueError) as exc:
                    if "id" in local.payload:
                        _event("after_claim_error", exc)
                        raise WorkerStop("Check the job, temporary file cleanup and VM before retrying.") from None
                    _event("before_claim_error", exc)
                    print(str(exc) if isinstance(exc, ValueError) else
                          f"File or queue unavailable ({type(exc).__name__}). No guest was started.")
                    print("The worker will stay open. Check the path and queue, then try again.")
                else:
                    if outcome and not outcome["rollback_verified"]:
                        raise WorkerStop("Check the VM state before restarting the worker.")
            problem = controller.check_local_vm()
            local.stage("blocked" if problem else "available")
    finally:
        local.close()
        _event("worker_stopped")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("sample", nargs="?", type=Path, help="Local .exe matching a pending request")
    mode.add_argument("--listen", action="store_true", help="Stay connected and prompt for local approvals")
    args = parser.parse_args()
    if not sys.stdin.isatty() or os.name != "nt":
        raise SystemExit("Use an interactive Windows console on the VirtualBox host.")
    os.environ["THREAT_SANDBOX_UPLOADS"] = str(Path(os.environ["LOCALAPPDATA"]) / "ThreatSandbox" / "vm-uploads")
    try:
        run_worker(QueueClient(read_keys()), args.sample)
    except (ValueError, WorkerStop) as exc:
        _event("worker_error", exc)
        raise SystemExit(str(exc)) from None
    except (OSError, KeyError, EOFError) as exc:
        _event("worker_error", exc)
        raise SystemExit(f"Worker stopped ({type(exc).__name__}). Check the local keys, file and network. "
                         "Check job and guest state before retrying.") from None
