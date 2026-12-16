# Railway deployment

The [container](../Dockerfile) runs one Gunicorn worker with Playwright Chromium and the two file models. It has no connection to the local VirtualBox guest. Set file analysis to static mode.

The existing Railway service was deployed through the CLI. For that workflow, check the linked project and environment with `railway status`, then use `railway up` from the repository root to deploy a release. A GitHub commit alone does not trigger a CLI deployment. For a new service connected to GitHub, follow the setup below.

Keep public file analysis in static mode. The optional [private VM queue](VM_QUEUE.md) uses a separate HTTPS workflow with independent keys.

## Before creating the Railway service

1. Push the project to a GitHub repository you control. Do not commit `.env`, uploaded samples, screenshots, or reports. `.env` and `uploads/` are ignored by Git.
2. Create a Railway project from that repository. Railway detects the root `Dockerfile` and uses it to build the service.
3. Add a Railway Volume to the service with mount path `/data`. The container writes screenshots and uploaded-file reports under `/data/uploads`.
4. Configure the service health-check path as `/healthz`.
5. Generate a Railway public domain after the first successful deploy.

## Railway service variables

Set these in the Railway service's Variables page:

| Variable | Value |
|---|---|
| `THREAT_SANDBOX_SECRET` | A new random secret of at least 32 characters. Generate with `python -c "import secrets; print(secrets.token_hex(32))"` and paste the output into Railway. |
| `THREAT_SANDBOX_UPLOADS` | `/data/uploads` |
| `THREAT_SANDBOX_VM_MODE` | `static` because Railway does not attach the local VirtualBox guest VM. |
| `TRUST_PROXY` | `true` for Railway public-domain traffic, which arrives through Railway's edge proxy. |
| `ALLOWED_ORIGINS` | Leave unset for same-origin Socket.IO connections. If using a separate frontend, set its exact `https://` origin. |

Railway supplies `PORT`. The [entrypoint](../docker-entrypoint.sh) listens on `0.0.0.0:$PORT`. Keep one replica because rate limits, background work and result polling share process memory. The volume preserves uploads independently of that memory.

With `TRUST_PROXY=true`, the application accepts forwarded headers from any immediate peer. Use that setting only behind an edge that controls incoming forwarding headers and prevents direct access to the server. Check the proxy chain before relying on IP-based limits.

## First deployment checks

- Wait for the health check to pass, then open the Railway public domain.
- Confirm the dashboard loads and the `/healthz` path returns `{"status":"ok"}`.
- Run a URL scan against a site you own or are authorized to test.
- Upload only a harmless test text file first. Confirm its result appears and the report link opens.
- Confirm reports remain after a service redeploy. Check Railway Volume usage regularly; uploads and screenshots accumulate under `/data/uploads`.
- Check Railway logs for model-load errors, Chromium startup errors, and restart loops.

## Public launch controls to decide before sharing the URL

The app currently has no user accounts. CSRF protection is not sign-in: anyone who can open the public site can request a token and submit URL scans or file uploads. Current per-IP limits are 10 uploads/minute, 20 REST URL scans/minute, and 15 Socket.IO URL scans/minute. Before announcing a public service, add an edge challenge or authentication and consider stricter quotas and upload retention limits. Do not assume that setting a secret Flask key makes the analysis endpoints private.

Check that the dashboard shows static mode. Review the storage policy for submitted files, including those that have no report. A restart clears the result cache while existing reports remain on the volume.

## Rollback

To roll back a failed update, redeploy the previous successful version from the deployment history. Keep the volume attached at `/data` to retain stored reports.

## Railway references

- [Deploy from a Dockerfile](https://docs.railway.com/builds/dockerfiles)
- [Expose a service on the injected port](https://docs.railway.com/networking/troubleshooting/application-failed-to-respond)
- [Attach persistent storage](https://docs.railway.com/volumes)
- [Configure a health check](https://docs.railway.com/deployments/healthchecks)
