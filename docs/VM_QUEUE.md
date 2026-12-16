# Private VirtualBox queue

Use this queue for a single operator and a dedicated Windows host. The hosted page computes SHA-256 in the browser. Only the digest and file size leave the browser when you request a run. The separate public upload form stores submitted files on the server.

## Check a job

1. Keep the disposable Windows guest powered off or at its verified saved baseline. Stop any other controllers using the VM. Open PowerShell in the project folder and run `.\start_local.bat --check`. This reads settings without starting Windows.
2. Run `.\.venv\Scripts\python.exe vm_keys.py --operator-key` in a private terminal. Open the HTTPS address it prints and enter the key in **Unlock queue**. Keep keys out of screenshots and chat.
3. Select an executable of at most 50 MiB and choose **Request analysis**. For the first check use a harmless executable such as `C:\Windows\System32\hostname.exe`.
4. On the Windows host, double-click `start_worker.bat` in the project directory and leave the window open. The worker uses an outbound HTTPS connection and reports its availability every 15 seconds. Type F and press Enter to browse for the matching file, or paste its full path at the worker prompt. For a single job, you can also run the following command.

   ```powershell
   .\.venv\Scripts\python.exe vm_worker.py "C:\Windows\System32\hostname.exe"
   ```

5. Compare the job ID and digest on both screens. Approve only your own request by typing the first eight characters of the ID. Pressing Enter without them leaves the request pending. Approval restores the snapshot and discards later changes in the guest.
6. Check the queue for confirmed launch, complete monitoring and verified rollback. Inspect the local controller output before retrying any incomplete run. A completed run alone does not establish file safety. Lock the queue when finished.

The worker processes one locally approved executable at a time. It accepts no download, path or command from Railway. Keep VM networking, clipboard, shared folders and drag and drop disabled. The worker returns the status, process record count and execution and rollback flags. When the monitor finishes and the model recognizes behavioral features, the local Random Forest also returns a prediction and model confidence. Detailed telemetry stays under `%LOCALAPPDATA%\ThreatSandbox\vm-uploads`.

## Live status and history

If the worker window closes, check `%LOCALAPPDATA%\ThreatSandbox\worker.log` for the last event. The log records event and exception types without file paths, passwords, tokens or guest output. A pre-claim error leaves the request pending. If the claim or rollback is unconfirmed, inspect the existing job and VM state before retrying.

The queue shows the latest reported stage and marks the worker offline after 60 seconds without a heartbeat. A heartbeat never extends a job deadline. After a disconnect the worker retries its heartbeat. At the prompt, press Enter to recheck the VM or type Q to quit. A blocked worker can report connectivity even when VirtualBox is unavailable. Jobs submitted while it is offline remain pending until claimed, cancelled or expired. The clock in job history uses the browser's local time.

Every API request uses HTTPS and a bearer key for the specified role. The original `/api/vm` routes remain available to existing clients.

| Endpoint | Role | Purpose |
| --- | --- | --- |
| `POST /api/sandbox/jobs` | Operator | Submit a SHA-256 digest and size |
| `GET /api/sandbox/jobs` | Operator | Review recent jobs, counts and worker availability |
| `GET /api/sandbox/jobs/<id>` | Operator | View job history and the latest result |
| `POST /api/worker/heartbeat` | Worker | Report availability or a stage tied to a valid lease |
| `POST /api/worker/claim` | Worker | Claim a matching ID, digest and size after local approval |
| `POST /api/worker/results` | Worker | Submit a bounded summary with the job ID and lease |

## Deployment and recovery

For a new installation, run `.\.venv\Scripts\python.exe vm_keys.py --setup https://your-service.up.railway.app` on the Windows host once with your actual HTTPS origin. This creates two random keys encrypted for that Windows account in the Git-ignored file `.env.vm-keys`. Never deploy this file. To print the two verification hashes again, run `.\.venv\Scripts\python.exe vm_keys.py --hashes`.

Configure `VM_QUEUE_OPERATOR_SHA256` and `VM_QUEUE_WORKER_SHA256` on the Railway service using the corresponding hashes. Keep both raw keys and the guest credentials off Railway. Without either variable the queue stays disabled. A partially configured pair fails startup. Retain static analysis on the public service. Use one replica, the persistent volume at `/data` and the trusted HTTPS proxy settings in [Railway deployment](RAILWAY.md). Docker sets `VM_QUEUE_DB=/data/vm-queue/jobs.sqlite3`.

Pending jobs expire after one hour. Use **Cancel request** before approval. Closing a browser does not stop the guest. If an approved worker loses contact, the job becomes **unknown** after 30 minutes. Check the VM before requesting another run. Only report delivery can retry automatically. The next queue request after 24 hours purges old records.

If a key is exposed, remove both verification variables together and redeploy to disable access. Inspect outstanding runs, store the old encrypted key file separately, generate a fresh pair and deploy the new hashes. If a guest password changes, update both the clean snapshot and the local `.env`.

## Optional PostgreSQL

The default installation uses SQLite on the persistent Railway volume. Leave `VM_QUEUE_POSTGRES_URL` unset to keep using it. For a separate PostgreSQL installation, use a dedicated database or schema and configure `VM_QUEUE_POSTGRES_URL` as a private service variable on the web service only. The adapter uses Psycopg 3 and serializes queue changes with a transaction-level advisory lock. Schema creation runs at startup.

Switching databases starts a separate queue. It does not copy history or pending jobs. Drain outstanding work, stop the worker and back up the original database before switching. Check that the service starts and that sign-in, heartbeat, claim and rollback work with a harmless fixture before resuming normal use. To return to the SQLite volume, stop the worker, resolve outstanding PostgreSQL jobs, remove the URL variable and redeploy.
