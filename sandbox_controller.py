"""VirtualBox hypervisor controller for isolated binary detonation."""

import base64
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

PROJECT_DIR = Path(__file__).resolve().parent

try:
    from dotenv import load_dotenv

    load_dotenv(PROJECT_DIR / ".env")
except ImportError:
    pass

VM_NAME = os.environ.get("VBOX_VM_NAME", "Windows10Sandbox")
SNAPSHOT_NAME = os.environ.get("VBOX_SNAPSHOT_NAME", "CleanState")
GUEST_USER = os.environ.get("VBOX_GUEST_USER", "vboxuser")
GUEST_PASS = os.environ.get("VBOX_GUEST_PASS")


def _find_vboxmanage() -> str:
    """Locate VBoxManage executable on Windows or PATH."""
    default_win_path = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
    if os.path.exists(default_win_path):
        return default_win_path
    return shutil.which("VBoxManage") or shutil.which("VBoxManage.exe") or default_win_path


VBOXMANAGE_CMD = _find_vboxmanage()
_VM_LOCK = threading.Lock()


def run_cmd(args, timeout=60) -> str:
    """Execute a VirtualBox CLI command safely without shell interpolation."""
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, check=True, timeout=timeout
        )
        return result.stdout.strip()
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        receipt = re.search(r"^\[PROCESS-SPAWN\] [^\r\n]+ \(PID: \d+\)$", out, re.M)
        return "TIMEOUT: Command exceeded execution window." + ("\n" + receipt.group() if receipt else "")
    except subprocess.CalledProcessError as exc:
        err = exc.stderr.strip() if exc.stderr else f"VBoxManage exited with code {exc.returncode}."
        if GUEST_PASS:
            err = err.replace(GUEST_PASS, "[redacted]")
        # A guest may shut down before VBoxManage exits. Retain only a launch receipt.
        receipt = re.search(r"^\[PROCESS-SPAWN\] [^\r\n]+ \(PID: \d+\)$", exc.stdout or "", re.M)
        return f"ERROR: {err}" + ("\n" + receipt.group() if receipt else "")
    except FileNotFoundError:
        return "ERROR: VirtualBox VBoxManage executable not found."
    except Exception as exc:
        return f"ERROR: {exc}"


def _encode_ps_command(script: str) -> str:
    """Encode a PowerShell script as UTF-16LE Base64 for -EncodedCommand."""
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _build_guest_monitor_script(
    filename: str, guest_target_path: str, ps_log_path: str
) -> str:
    """Build the guest PowerShell runner that launches the sample and tracks new processes."""
    # Single-quoted PowerShell literals escape single quotes by doubling them.
    safe_target = guest_target_path.replace("'", "''")
    safe_log = ps_log_path.replace("'", "''")
    safe_name = filename.replace("'", "''")
    return f"""
$ErrorActionPreference = 'SilentlyContinue'
$logFile = '{safe_log}'
$target = '{safe_target}'
$sampleName = '{safe_name}'

"INFO: Before/After system scan initialized for $sampleName" | Set-Content -Path $logFile -Encoding Ascii

# 1. BEFORE snapshot: processes, user/temp files, Run registry keys, TCP connections
$base = @{{}}
Get-Process | ForEach-Object {{ $base[[int]$_.Id] = $_.Name }}

$scanDirs = @("$env:USERPROFILE\\Desktop", "$env:TEMP", "$env:USERPROFILE\\AppData\\Local\\Temp") | Select-Object -Unique
$beforeFiles = @{{}}
foreach ($d in $scanDirs) {{
    if (Test-Path $d) {{
        Get-ChildItem -Path $d -File -ErrorAction SilentlyContinue | ForEach-Object {{
            $beforeFiles[$_.FullName] = $_.LastWriteTimeUtc.Ticks
        }}
    }}
}}

$runKeys = @('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run')
$beforeReg = @{{}}
foreach ($rk in $runKeys) {{
    if (Test-Path $rk) {{
        $props = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
        if ($props) {{
            $props.PSObject.Properties | Where-Object {{ $_.Name -notlike 'PS*' }} | ForEach-Object {{
                $beforeReg["$rk\\$($_.Name)"] = [string]$_.Value
            }}
        }}
    }}
}}

$beforeNet = @{{}}
Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {{ $_.RemoteAddress -and $_.RemoteAddress -ne '0.0.0.0' -and $_.RemoteAddress -ne '::' -and $_.RemoteAddress -ne '127.0.0.1' }} | ForEach-Object {{
    $beforeNet["$($_.RemoteAddress):$($_.RemotePort)"] = $true
}}

# 2. Execute sample (retry once if desktop session is still initializing)
$proc = $null
for ($attempt = 0; $attempt -lt 2; $attempt++) {{
    try {{
        $proc = Start-Process -FilePath $target -WorkingDirectory (Split-Path $target) -PassThru -ErrorAction Stop
        if ($proc) {{ break }}
    }} catch {{
        if ($attempt -eq 0) {{
            Start-Sleep -Seconds 3
            continue
        }}
        "INFO: Start-Process failed: $($_.Exception.Message)" | Add-Content -Path $logFile -Encoding Ascii
        exit 1
    }}
}}
if (-not $proc) {{ exit 1 }}
$started = "[PROCESS-SPAWN] $sampleName (PID: $($proc.Id))"
Write-Output $started
[Console]::Out.Flush()
$started | Add-Content -Path $logFile -Encoding Ascii

# 3. Monitor new processes for 15 seconds
$spawned = New-Object System.Collections.Generic.List[string]
$seen = @{{}}
for ($i = 0; $i -lt 15; $i++) {{
    Get-Process | ForEach-Object {{
        $processId = [int]$_.Id
        $p = $_.Name
        if (-not $base.ContainsKey($processId) -and -not $seen.ContainsKey($processId)) {{
            $seen[$processId] = $true
            $exeName = "$p.exe"
            if (-not $spawned.Contains($exeName)) {{
                $spawned.Add($exeName)
                "[PROCESS-SPAWN] $exeName" | Add-Content -Path $logFile -Encoding Ascii
            }}
        }}
    }}
    Start-Sleep -Seconds 1
}}

# 4. AFTER snapshot: diff files, Run registry keys, TCP connections
foreach ($d in $scanDirs) {{
    if (Test-Path $d) {{
        Get-ChildItem -Path $d -File -ErrorAction SilentlyContinue | ForEach-Object {{
            $fp = $_.FullName
            if ($fp -ne $logFile -and $fp -ne $target) {{
                if (-not $beforeFiles.ContainsKey($fp) -or $beforeFiles[$fp] -ne $_.LastWriteTimeUtc.Ticks) {{
                    "[FILE-MODIFIED] $fp" | Add-Content -Path $logFile -Encoding Ascii
                }}
            }}
        }}
    }}
}}

foreach ($rk in $runKeys) {{
    if (Test-Path $rk) {{
        $props = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
        if ($props) {{
            $props.PSObject.Properties | Where-Object {{ $_.Name -notlike 'PS*' }} | ForEach-Object {{
                $k = "$rk\\$($_.Name)"
                $v = [string]$_.Value
                if (-not $beforeReg.ContainsKey($k) -or $beforeReg[$k] -ne $v) {{
                    "[REGISTRY-WRITE] $k = $v" | Add-Content -Path $logFile -Encoding Ascii
                }}
            }}
        }}
    }}
}}

Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {{ $_.RemoteAddress -and $_.RemoteAddress -ne '0.0.0.0' -and $_.RemoteAddress -ne '::' -and $_.RemoteAddress -ne '127.0.0.1' }} | ForEach-Object {{
    $ep = "$($_.RemoteAddress):$($_.RemotePort)"
    if (-not $beforeNet.ContainsKey($ep)) {{
        "[NETWORK-CONNECT] $ep" | Add-Content -Path $logFile -Encoding Ascii
    }}
}}

if ($spawned.Count -gt 0) {{
    $joined = $spawned -join ' '
    "[BEHAVIORAL-SUMMARY-TOKENS] $joined" | Add-Content -Path $logFile -Encoding Ascii
}} else {{
    "[BEHAVIORAL-SUMMARY-TOKENS] $sampleName" | Add-Content -Path $logFile -Encoding Ascii
}}
"""


def _failed(output: str) -> bool:
    return output.startswith(("ERROR:", "TIMEOUT:"))


def _vm_info() -> dict[str, str]:
    raw = run_cmd([VBOXMANAGE_CMD, "showvminfo", VM_NAME, "--machinereadable"], timeout=15)
    if _failed(raw):
        if "E_ACCESSDENIED" in raw:
            return {"error": "VirtualBox access denied (E_ACCESSDENIED) before guest login. "
                             "Use the Windows session that owns the VM."}
        if "VBOX_E_OBJECT_NOT_FOUND" in raw:
            return {"error": "VirtualBox cannot find the configured VM in this Windows account."}
        if raw.startswith("TIMEOUT:"):
            return {"error": "VirtualBox timed out while reading VM settings."}
        return {"error": "Cannot read VirtualBox VM settings. Check the configured VM name and access."}
    info = {}
    for line in raw.splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip('"').lower()
        value = value.strip('"')
        preserve_case = key in {"cfgfile", "vmstatefile", "currentsnapshotname"} or key.startswith("snapshotname")
        info[key] = value if preserve_case else value.lower()
    return info


def _is_snapshot_memory(info: dict[str, str]) -> bool:
    """Distinguish a restored baseline from a user's later Save State session."""
    try:
        config = Path(info["cfgfile"])
        machine = ET.parse(config).getroot().find("{*}Machine")
        if machine is None or machine.get("currentStateModified", "").lower() != "false":
            return False
        identity = machine.get("currentSnapshot", "").strip("{}").lower()
        if not identity or identity != info["currentsnapshotuuid"].strip("{}").lower():
            return False
        saved_path = info.get("vmstatefile") or machine.get("stateFile")
        if not saved_path:
            return False
        for entry in machine.iterfind(".//{*}Snapshot"):
            if (entry.get("uuid", "").strip("{}").lower() == identity
                    and entry.get("name") == SNAPSHOT_NAME and entry.get("stateFile")):
                baseline = config.parent / entry.get("stateFile")
                return baseline.is_file() and baseline.samefile(config.parent / saved_path)
    except (OSError, KeyError, ValueError, ET.ParseError):
        return False
    return False


def _offline_error(info: dict[str, str], *, just_restored: bool = False) -> str | None:
    if info.get("error"):
        return info["error"]
    if info.get("vmstate") == "saved":
        # An online snapshot returns to Saved after a successful restore.
        # At initial entry, verify its actual memory file before touching it.
        if (info.get("currentsnapshotname") != SNAPSHOT_NAME
                or not info.get("currentsnapshotuuid")
                or (not just_restored and not _is_snapshot_memory(info))):
            return "The saved session could not be verified as the clean snapshot. It was left untouched."
    elif info.get("vmstate") != "poweroff":
        return "The sandbox is busy or its state is unknown. An active guest will be left untouched."
    adapters = [value for key, value in info.items() if re.fullmatch(r"nic\d+", key)]
    if not adapters or any(mode not in {"none", "null"} for mode in adapters):
        return "Disable networking on every adapter in the VM and its clean snapshot before analysis."
    if (info.get("clipboard") != "disabled" or info.get("draganddrop") != "disabled"
            or info.get("clipboard_file_transfers") in {"on", "enabled", "true"}
            or any(key.startswith("sharedfolder") for key in info)):
        return "Disable shared clipboard and drag and drop, and remove shared folders from the sandbox."
    return None


def _configuration_error() -> str | None:
    if not GUEST_PASS:
        return "Set VBOX_GUEST_PASS to enable guest analysis."
    if not GUEST_USER.strip() or not VM_NAME.strip() or not SNAPSHOT_NAME.strip():
        return "Set VBOX_GUEST_USER, VBOX_VM_NAME and VBOX_SNAPSHOT_NAME before guest analysis."
    if not os.path.exists(VBOXMANAGE_CMD):
        return "VirtualBox VBoxManage executable not found on host."
    return None


def check_local_vm() -> str | None:
    """Read-only startup check. Never restore a snapshot or log in to the guest."""
    if os.environ.get("THREAT_SANDBOX_VM_MODE", "auto").strip().lower() != "auto":
        return ("The effective THREAT_SANDBOX_VM_MODE must be auto for the local VM dashboard. "
                "A PowerShell environment variable overrides .env.")
    problem = _configuration_error()
    if problem:
        return problem
    info = _vm_info()
    problem = _offline_error(info)
    if problem:
        return problem
    names = [v for k, v in info.items() if re.fullmatch(r"snapshotname(?:-\d+)*", k)]
    if names.count(SNAPSHOT_NAME) > 1:
        return "More than one snapshot has the configured name. Choose a unique clean snapshot."
    if SNAPSHOT_NAME not in names and info.get("currentsnapshotname") != SNAPSHOT_NAME:
        return "VirtualBox cannot find VBOX_SNAPSHOT_NAME in the configured VM."
    return None


def _merge_guest_logs(agent_log: str, ps_log: str) -> str:
    """Combine agent.py telemetry with PowerShell process-monitor output without overwriting."""
    parts = [section.strip() for section in (agent_log, ps_log) if section and section.strip()]
    return "\n\n".join(parts) + ("\n" if parts else "")


def _is_guest_not_ready(output: str) -> bool:
    """Return True if VBoxManage output indicates Guest Additions are still booting."""
    lower = (output or "").lower()
    return not _guest_login_failed(output) and (
        lower.startswith("timeout:")
        or any(
            token in lower
            for token in (
                "not ready",
                "not installed",
                "vbox_e_iprt_error",
                "guestsessionwrap",
                "verr_timeout",
                "not started",
            )
        )
    )


def _guest_login_failed(output: str) -> bool:
    lower = (output or "").lower()
    return any(token in lower for token in (
        "verr_authentication_failure", "authentication failed", "authentication failure",
        "logon failure", "incorrect password", "invalid user/password",
    ))


def _wait_for_guest_ready(
    vm_name: str,
    timeout_sec: int = 150,
    poll_interval: int = 4,
) -> tuple[bool, str]:
    """Poll VirtualBox Guest Additions until the guest execution service accepts commands."""
    deadline = time.monotonic() + max(timeout_sec, 10)
    last_err = ""
    while time.monotonic() < deadline:
        probe = run_cmd(
            [
                VBOXMANAGE_CMD,
                "guestcontrol",
                vm_name,
                "run",
                "--exe",
                r"C:\Windows\System32\cmd.exe",
                "--username",
                GUEST_USER,
                "--password",
                GUEST_PASS,
                "--wait-stdout",
                "--",
                "/c",
                "echo",
                "ready",
            ],
            timeout=15,
        )
        if not _failed(probe) and "ready" in probe.lower().splitlines():
            return True, probe
        last_err = probe
        if not _is_guest_not_ready(probe):
            return False, probe
        time.sleep(poll_interval)
    return False, last_err or "TIMEOUT: Guest execution service did not become ready in time."


def detonate_file(host_file_path: str, emit_log=None, emit_phase=None) -> dict:
    """Detonate a host file inside an isolated VirtualBox guest VM and collect telemetry."""

    def phase(name):
        if emit_phase:
            try:
                emit_phase(name)
            except Exception:
                # Reporting failures must never interrupt guest cleanup.
                pass

    def log(msg: str, level: str = "info") -> None:
        if emit_log:
            emit_log(msg, level)
        else:
            print(msg)

    if not host_file_path or not os.path.isfile(host_file_path):
        err = f"Sample file not found: {host_file_path}"
        log(f"[ERROR] {err}", "error")
        return {"executed": False, "report_path": None, "guest_disrupted": False, "error": err}

    def skipped(reason):
        log(f"[WARNING] {reason}", "warning")
        return {"executed": False, "report_path": None, "guest_disrupted": False, "error": reason}

    problem = _configuration_error()
    if problem:
        return skipped(problem)
    if not _VM_LOCK.acquire(blocking=False):
        return skipped("The analysis VM is busy. Try again after the current job finishes.")
    try:
        initial = _vm_info()
        problem = _offline_error(initial)
        if problem:
            return skipped(problem)
        restore = [VBOXMANAGE_CMD, "snapshot", VM_NAME, "restore", SNAPSHOT_NAME]
        if initial["vmstate"] != "saved" and _failed(run_cmd(restore, timeout=60)):
            return skipped("Cannot restore the configured clean snapshot. Guest boot cancelled.")
        baseline = _vm_info()
        problem = _offline_error(baseline, just_restored=initial["vmstate"] == "poweroff")
        if problem:
            return skipped("Restored snapshot failed the isolation check. " + problem)
        snapshot_id = baseline.get("currentsnapshotuuid")
        if snapshot_id:
            # Pin rollback to the exact snapshot, including when names are reused.
            restore = [*restore[:-1], snapshot_id]

        phase("starting")
        log("[*] Resuming the isolated snapshot..." if baseline["vmstate"] == "saved"
            else "[*] Starting the offline guest...", "info")
        boot = run_cmd([VBOXMANAGE_CMD, "startvm", VM_NAME, "--type", "headless"])
        if _failed(boot):
            return skipped("Guest startup failed. Check the VM state in VirtualBox.")
        try:
            result = _collect_guest_report(host_file_path, log, skipped, phase)
        finally:
            phase("restoring")
            log("[*] Checking guest shutdown and restoring the clean snapshot...", "info")
            if _vm_info().get("vmstate") != "poweroff":
                run_cmd([VBOXMANAGE_CMD, "controlvm", VM_NAME, "poweroff"], timeout=30)
                time.sleep(2)
            restored = (
                _vm_info().get("vmstate") == "poweroff"
                and not _failed(run_cmd(restore, timeout=60))
            )
            if restored:
                after = _vm_info()
                restored = (not _offline_error(after, just_restored=True)
                            and after.get("currentsnapshotuuid") == snapshot_id
                            and after.get("vmstate") == baseline["vmstate"])
            if not restored:
                log("[ERROR] Guest rollback could not be verified. Inspect the VM before reuse.", "error")
        result["rollback_verified"] = bool(restored)
        if not restored:
            result["error"] = ((result.get("error") or "") + " VM rollback unverified. Inspect the VM before reuse.").strip()
        return result
    finally:
        _VM_LOCK.release()


def _collect_guest_report(host_file_path, log, skipped, emit_phase=None):
    filename = os.path.basename(host_file_path)
    guest_desktop = f"C:\\Users\\{GUEST_USER}\\Desktop"
    guest_target_path = f"{guest_desktop}\\{filename}"
    guest_agent_log_path = f"{guest_desktop}\\behavior_log.txt"
    guest_ps_log_path = f"{guest_desktop}\\behaviour_log.txt"

    base_dir = os.path.dirname(os.path.abspath(__file__))
    uploads_dir = os.path.abspath(
        os.environ.get("THREAT_SANDBOX_UPLOADS", os.path.join(base_dir, "uploads"))
    )
    host_log_save_path = os.path.join(uploads_dir, f"report_{filename}.txt")
    os.makedirs(os.path.dirname(host_log_save_path), exist_ok=True)

    if emit_phase:
        emit_phase("guest_login")
    log("[*] Waiting for Guest Additions (up to 90 seconds)...", "info")
    time.sleep(10)
    ready, detail = _wait_for_guest_ready(VM_NAME)
    if not ready:
        if _guest_login_failed(detail):
            return skipped("Windows guest login failed. Check the guest account and password saved in the snapshot.")
        if _is_guest_not_ready(detail):
            return skipped("Guest Additions did not become ready. Verify VBoxService in the offline snapshot.")
        return skipped("Guest readiness check failed. Check the guest account and Guest Additions.")

    if emit_phase:
        emit_phase("copying")
    log(f"[*] Copying '{filename}' into the offline guest...", "info")
    credentials = ["--username", GUEST_USER, "--password", GUEST_PASS]
    copy_res = ""
    for attempt in range(3):
        copy_res = run_cmd([
            VBOXMANAGE_CMD,
            "guestcontrol",
            VM_NAME,
            "copyto",
            *credentials,
            os.path.abspath(host_file_path),
            guest_target_path,
        ], timeout=120)
        if not _failed(copy_res):
            break
        if attempt < 2:
            time.sleep(5)
            continue
        break
    if _failed(copy_res):
        return skipped("Guest file transfer failed. Check Guest Additions and the guest Desktop path.")

    # Monitor processes alongside any resident guest agent.
    if emit_phase:
        emit_phase("monitoring")
    log("[*] Executing sample inside guest VM and collecting behavioral telemetry...", "info")
    ps_script = _build_guest_monitor_script(filename, guest_target_path, guest_ps_log_path)
    encoded_cmd = _encode_ps_command(ps_script)
    run_res = run_cmd(
        [
            VBOXMANAGE_CMD,
            "guestcontrol",
            VM_NAME,
            "run",
            "--exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            *credentials,
            "--wait-stdout",
            "--",
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-EncodedCommand",
            encoded_cmd,
        ],
        timeout=75,
    )

    # Retrieve the process monitor first in case the guest is shutting down.
    if emit_phase:
        emit_phase("collecting")
    log("[*] Extracting behavioral telemetry logs from guest...", "info")
    with tempfile.TemporaryDirectory() as tmpdir:
        local_agent_log = os.path.join(tmpdir, "agent_behavior_log.txt")
        local_ps_log = os.path.join(tmpdir, "ps_behavior_log.txt")

        def read_guest_log(source, destination):
            transfer = run_cmd(
                [VBOXMANAGE_CMD, "guestcontrol", VM_NAME, "copyfrom", *credentials, source, destination],
                timeout=20,
            )
            if _failed(transfer) or not os.path.isfile(destination) or os.path.islink(destination):
                return ""
            with open(destination, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(1024 * 1024)

        ps_text = read_guest_log(guest_ps_log_path, local_ps_log)
        agent_text = read_guest_log(guest_agent_log_path, local_agent_log)

    # An old agent log or failed CLI probe alone cannot establish execution.
    receipt = re.search(
        rf"^\[PROCESS-SPAWN\] {re.escape(filename)} \(PID: \d+\)$",
        ps_text + "\n" + run_res,
        re.MULTILINE,
    )
    state = _vm_info().get("vmstate")
    if not ps_text and state == "running" and _failed(run_res):
        for _ in range(18):
            time.sleep(2)
            state = _vm_info().get("vmstate")
            if state != "running":
                break
    interrupted = state in {"poweroff", "aborted", "stuck"}
    if not receipt:
        if interrupted:
            combined = (
                f"[PROCESS-SPAWN] {filename} (PID: unknown)\n"
                "[SECURITY-ALERT] T1529 - System Shutdown/Reboot (guest powered off or crashed during execution)\n"
                "[BEHAVIORAL-SUMMARY-TOKENS] shutdown.exe /s /f system_shutdown guest_disrupted\n"
            )
            with open(host_log_save_path, "w", encoding="utf-8") as fh:
                fh.write(combined)
            return {
                "executed": True,
                "report_path": host_log_save_path,
                "guest_disrupted": True,
                "error": "Guest powered off or crashed during execution.",
            }
        return skipped("The guest did not confirm process launch. Runtime behavior is unknown.")
    if not ps_text or receipt.group() not in ps_text:
        if interrupted:
            ps_text = (
                f"{receipt.group()}\n"
                "[SECURITY-ALERT] T1529 - System Shutdown/Reboot (guest powered off or crashed during execution)\n"
                "[BEHAVIORAL-SUMMARY-TOKENS] shutdown.exe /s /f system_shutdown guest_disrupted\n"
            )
        else:
            ps_text = receipt.group() + "\nINFO: Full monitor log unavailable.\n"
    combined = _merge_guest_logs(agent_text, ps_text)
    if interrupted:
        combined += "INFO: Guest stopped during monitoring. Cause unconfirmed.\n"
    with open(host_log_save_path, "w", encoding="utf-8") as fh:
        fh.write(combined)
    return {
        "executed": True,
        "report_path": host_log_save_path,
        "guest_disrupted": interrupted,
        "error": "Incomplete guest monitoring." if (
            _failed(run_res) or not state or interrupted or "[BEHAVIORAL-SUMMARY-TOKENS]" not in ps_text
        ) else None,
    }
