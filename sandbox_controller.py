"""VirtualBox hypervisor controller for isolated binary detonation."""

import base64
import logging
import os
import shutil
import subprocess
import tempfile
import time

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

logger = logging.getLogger("threat_sandbox.sandbox_controller")

VM_NAME = os.environ.get("VBOX_VM_NAME", "Windows10Sandbox")
SNAPSHOT_NAME = os.environ.get("VBOX_SNAPSHOT_NAME", "CleanState")
GUEST_USER = os.environ.get("VBOX_GUEST_USER", "vboxuser")
_DEFAULT_GUEST_PASS = "SandboxPass@2026!"
GUEST_PASS = os.environ.get("VBOX_GUEST_PASS") or _DEFAULT_GUEST_PASS
if GUEST_PASS == _DEFAULT_GUEST_PASS:
    logger.warning(
        "VBOX_GUEST_PASS is using the default fallback password; configure VBOX_GUEST_PASS in .env."
    )


def _find_vboxmanage() -> str:
    """Locate VBoxManage executable on Windows or PATH."""
    default_win_path = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
    if os.path.exists(default_win_path):
        return default_win_path
    return shutil.which("VBoxManage") or shutil.which("VBoxManage.exe") or default_win_path


VBOXMANAGE_CMD = _find_vboxmanage()


def run_cmd(args, timeout=60) -> str:
    """Execute a VirtualBox CLI command safely without shell interpolation."""
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, check=True, timeout=timeout
        )
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT: Command exceeded execution window."
    except subprocess.CalledProcessError as exc:
        err = exc.stderr.strip() if exc.stderr else str(exc)
        return f"ERROR: {err}"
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

"INFO: Process monitor initialized for $sampleName" | Set-Content -Path $logFile -Encoding Ascii
$base = @{{}}
Get-Process | ForEach-Object {{ $base[[int]$_.Id] = $_.Name }}
$proc = Start-Process -FilePath $target -PassThru
if ($proc) {{
    "[PROCESS-SPAWN] $($proc.ProcessName).exe (PID: $($proc.Id))" | Add-Content -Path $logFile -Encoding Ascii
}} else {{
    "[PROCESS-SPAWN] $sampleName" | Add-Content -Path $logFile -Encoding Ascii
}}

$spawned = New-Object System.Collections.Generic.List[string]
$seen = @{{}}
for ($i = 0; $i -lt 15; $i++) {{
    Get-Process | ForEach-Object {{
        $pid = [int]$_.Id
        $p = $_.Name
        if (-not $base.ContainsKey($pid) -and -not $seen.ContainsKey($pid)) {{
            $seen[$pid] = $true
            $exeName = "$p.exe"
        if (-not $spawned.Contains($exeName)) {{
            $spawned.Add($exeName)
            "[PROCESS-SPAWN] $exeName" | Add-Content -Path $logFile -Encoding Ascii
        }}
        }}
    }}
    Start-Sleep -Seconds 1
}}

if ($spawned.Count -gt 0) {{
    $joined = $spawned -join ' '
    "[BEHAVIORAL-SUMMARY-TOKENS] $joined" | Add-Content -Path $logFile -Encoding Ascii
}} else {{
    "[BEHAVIORAL-SUMMARY-TOKENS] $sampleName" | Add-Content -Path $logFile -Encoding Ascii
}}
"""


def _is_vm_running(vm_name: str) -> bool:
    """Return True when VirtualBox reports the VM is in a running state."""
    info = run_cmd([VBOXMANAGE_CMD, "showvminfo", vm_name, "--machinereadable"], timeout=10)
    return 'VMState="running"' in info


def _merge_guest_logs(agent_log: str, ps_log: str) -> str:
    """Combine agent.py telemetry with PowerShell process-monitor output without overwriting."""
    parts = [section.strip() for section in (agent_log, ps_log) if section and section.strip()]
    return "\n\n".join(parts) + ("\n" if parts else "")


def _is_guest_not_ready(output: str) -> bool:
    """Return True if VBoxManage output indicates Guest Additions are still booting."""
    lower = (output or "").lower()
    return "not ready" in lower or "vbox_e_iprt_error" in lower or "guestsessionwrap" in lower


def _wait_for_guest_ready(
    vm_name: str,
    timeout_sec: int = 90,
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
                "--",
                "/c",
                "echo",
                "ready",
            ],
            timeout=15,
        )
        if not (probe.startswith("ERROR") or probe.startswith("TIMEOUT")):
            return True, probe
        last_err = probe
        if not _is_guest_not_ready(probe):
            return False, probe
        time.sleep(poll_interval)
    return False, last_err or "TIMEOUT: Guest execution service did not become ready in time."


def detonate_file(host_file_path: str, emit_log=None) -> dict:
    """Detonate a host file inside an isolated VirtualBox guest VM and collect telemetry."""

    def log(msg: str, level: str = "info") -> None:
        if emit_log:
            emit_log(msg, level)
        else:
            print(msg)

    if not host_file_path or not os.path.isfile(host_file_path):
        err = f"Sample file not found: {host_file_path}"
        log(f"[ERROR] {err}", "error")
        return {"executed": False, "report_path": None, "guest_disrupted": False, "error": err}

    if not os.path.exists(VBOXMANAGE_CMD):
        err = "VirtualBox VBoxManage executable not found on host."
        log(f"[WARNING] {err} Falling back to static analysis.", "warning")
        return {"executed": False, "report_path": None, "guest_disrupted": False, "error": err}

    filename = os.path.basename(host_file_path)
    guest_desktop = f"C:\\Users\\{GUEST_USER}\\Desktop"
    guest_target_path = f"{guest_desktop}\\{filename}"
    guest_agent_log_path = f"{guest_desktop}\\behavior_log.txt"
    guest_ps_log_path = f"{guest_desktop}\\ps_behavior_log.txt"

    base_dir = os.path.dirname(os.path.abspath(__file__))
    uploads_dir = os.path.abspath(
        os.environ.get("THREAT_SANDBOX_UPLOADS", os.path.join(base_dir, "uploads"))
    )
    host_log_save_path = os.path.join(uploads_dir, f"report_{filename}.txt")
    os.makedirs(os.path.dirname(host_log_save_path), exist_ok=True)

    vm_booted = False
    try:
        # 1. Power off any stale VM state
        run_cmd([VBOXMANAGE_CMD, "controlvm", VM_NAME, "poweroff"], timeout=15)
        time.sleep(2)
        run_cmd([VBOXMANAGE_CMD, "discardstate", VM_NAME], timeout=15)

        # 2. Restore baseline snapshot
        log(f"[*] Checking for snapshot '{SNAPSHOT_NAME}' on '{VM_NAME}'...", "info")
        restore_res = run_cmd([VBOXMANAGE_CMD, "snapshot", VM_NAME, "restore", SNAPSHOT_NAME])
        if restore_res.startswith("ERROR") or restore_res.startswith("TIMEOUT"):
            log("[*] Snapshot restore unavailable. Proceeding with cold boot...", "info")
            boot_wait = 45
        else:
            log(f"[*] Restored '{VM_NAME}' to snapshot '{SNAPSHOT_NAME}'.", "success")
            boot_wait = 25

        # 3. Boot VM headlessly
        log("[*] Booting isolated VirtualBox guest environment...", "info")
        boot_res = run_cmd([VBOXMANAGE_CMD, "startvm", VM_NAME, "--type", "headless"])
        if boot_res.startswith("ERROR") or boot_res.startswith("TIMEOUT"):
            log(f"[ERROR] VM failed to start: {boot_res}", "error")
            return {"executed": False, "report_path": None, "guest_disrupted": False, "error": boot_res}
        vm_booted = True

        log(f"[*] Waiting for guest OS and Guest Additions (up to {max(boot_wait, 90)}s)...", "info")
        time.sleep(min(boot_wait, 10))
        ready, ready_err = _wait_for_guest_ready(VM_NAME, timeout_sec=max(boot_wait, 90))
        if not ready:
            log(f"[ERROR] Guest Additions execution service not ready: {ready_err}", "error")
            return {"executed": False, "report_path": None, "guest_disrupted": False, "error": ready_err}

        # 4. Copy sample into guest Desktop (with transient retry if guest session is still settling)
        log(f"[*] Injecting '{filename}' into guest VM...", "info")
        copy_res = ""
        for attempt in range(3):
            copy_res = run_cmd([
                VBOXMANAGE_CMD,
                "guestcontrol",
                VM_NAME,
                "copyto",
                os.path.abspath(host_file_path),
                guest_target_path,
                "--username",
                GUEST_USER,
                "--password",
                GUEST_PASS,
            ])
            if not (copy_res.startswith("ERROR") or copy_res.startswith("TIMEOUT")):
                break
            if attempt < 2 and _is_guest_not_ready(copy_res):
                time.sleep(3)
                continue
            break
        if copy_res.startswith("ERROR") or copy_res.startswith("TIMEOUT"):
            log(f"[ERROR] File copy to guest failed: {copy_res}", "error")
            return {"executed": False, "report_path": None, "guest_disrupted": False, "error": copy_res}

        # 5. Execute sample and monitor processes in parallel with any resident agent.py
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
                "--username",
                GUEST_USER,
                "--password",
                GUEST_PASS,
                "--",
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-InputFormat",
                "None",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded_cmd,
            ],
            timeout=35,
        )

        # 6. Retrieve both agent.py log (if running) and PowerShell monitor log
        log("[*] Extracting behavioral telemetry logs from guest...", "info")
        with tempfile.TemporaryDirectory() as tmpdir:
            local_agent_log = os.path.join(tmpdir, "agent_behavior_log.txt")
            local_ps_log = os.path.join(tmpdir, "ps_behavior_log.txt")

            agent_pull = run_cmd(
                [
                    VBOXMANAGE_CMD,
                    "guestcontrol",
                    VM_NAME,
                    "copyfrom",
                    guest_agent_log_path,
                    local_agent_log,
                    "--username",
                    GUEST_USER,
                    "--password",
                    GUEST_PASS,
                ],
                timeout=20,
            )
            ps_pull = run_cmd(
                [
                    VBOXMANAGE_CMD,
                    "guestcontrol",
                    VM_NAME,
                    "copyfrom",
                    guest_ps_log_path,
                    local_ps_log,
                    "--username",
                    GUEST_USER,
                    "--password",
                    GUEST_PASS,
                ],
                timeout=20,
            )

            agent_text = ""
            if not agent_pull.startswith("ERROR") and os.path.exists(local_agent_log):
                with open(local_agent_log, "r", encoding="utf-8", errors="ignore") as fh:
                    agent_text = fh.read()

            ps_text = ""
            if not ps_pull.startswith("ERROR") and os.path.exists(local_ps_log):
                with open(local_ps_log, "r", encoding="utf-8", errors="ignore") as fh:
                    ps_text = fh.read()

            combined = _merge_guest_logs(agent_text, ps_text)

        if combined:
            with open(host_log_save_path, "w", encoding="utf-8") as fh:
                fh.write(combined)
            log(f"[SUCCESS] Telemetry retrieved and saved to {host_log_save_path}", "success")
            return {
                "executed": True,
                "report_path": host_log_save_path,
                "guest_disrupted": False,
                "error": None,
            }

        # Only treat missing logs as guest disruption if the VM unexpectedly went down mid-run
        vm_still_up = _is_vm_running(VM_NAME)
        if not vm_still_up:
            disruption_note = (
                f"INFO: Telemetry monitoring initialized for {filename}\n"
                f"[PROCESS-SPAWN] {filename}\n"
                f"[SECURITY-ALERT] Guest VM terminated or became unreachable after sample execution ({run_res})\n"
                f"[BEHAVIORAL-SUMMARY-TOKENS] {filename}\n"
            )
            with open(host_log_save_path, "w", encoding="utf-8") as fh:
                fh.write(disruption_note)
            log("[WARNING] Guest VM unexpectedly powered off after sample launch.", "warning")
            return {
                "executed": True,
                "report_path": host_log_save_path,
                "guest_disrupted": True,
                "error": None,
            }

        err_msg = f"Guest logs could not be retrieved ({run_res})."
        log(f"[WARNING] {err_msg}", "warning")
        return {"executed": False, "report_path": None, "guest_disrupted": False, "error": err_msg}
    finally:
        if vm_booted:
            log("[*] Terminating guest VM and reverting state...", "info")
            run_cmd([VBOXMANAGE_CMD, "controlvm", VM_NAME, "poweroff"], timeout=15)
            run_cmd([VBOXMANAGE_CMD, "snapshot", VM_NAME, "restore", SNAPSHOT_NAME], timeout=20)
