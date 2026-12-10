# Railway Deployment Checklist

This project can run on Railway as a Docker service. URL scans run with the bundled Playwright Chromium browser. Railway does not provide the VirtualBox VM configured for local dynamic detonation, so uploaded files use the project's static classification/fallback path there.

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

Railway supplies `PORT`; the container listens on `0.0.0.0:$PORT`. Keep the service at one replica: rate limits, background work, and result polling use in-process state, and a Railway Volume is attached to one service instance. Railway documents that volume contents persist at the configured mount path and that volumes are mounted at runtime.

`TRUST_PROXY=true` is for Railway's public edge, which Railway says replaces incoming `X-Forwarded-For` values on public-domain requests. If you add another proxy/CDN in front of Railway, re-check the forwarded-header chain before relying on IP-based limits.

## First deployment checks

- Wait for the health check to pass, then open the Railway public domain.
- Confirm the dashboard loads and the `/healthz` path returns `{"status":"ok"}`.
- Run a URL scan against a site you own or are authorized to test.
- Upload only a harmless test text file first. Confirm its result appears and the report link opens.
- Confirm reports remain after a service redeploy. Check Railway Volume usage regularly; uploads and screenshots accumulate under `/data/uploads`.
- Check Railway logs for model-load errors, Chromium startup errors, and restart loops.

## Public launch controls to decide before sharing the URL

The app currently has no user accounts. CSRF protection is not sign-in: anyone who can open the public site can request a token and submit URL scans or file uploads. Current per-IP limits are 10 uploads/minute, 20 REST URL scans/minute, and 15 Socket.IO URL scans/minute. Before announcing a public service, add an edge challenge or authentication and consider stricter quotas and upload retention limits. Do not assume that setting a secret Flask key makes the analysis endpoints private.

Cloud hosting does not include the local `Windows10Sandbox` VM, `CleanState` snapshot, or VirtualBox Guest Additions. The interface should report the static mode for those cases; do not advertise cloud uploads as dynamically detonated until a separate isolated VM service has been designed and connected.

## Rollback

If the first deploy fails, use Railway's deployment history to redeploy the previous successful version. Keep the Volume attached at `/data`; do not delete or detach it as a troubleshooting step unless you intend to remove stored reports.

## Railway references

- [Deploy from a Dockerfile](https://docs.railway.com/builds/dockerfiles)
- [Expose a service on the injected port](https://docs.railway.com/networking/troubleshooting/application-failed-to-respond)
- [Attach persistent storage](https://docs.railway.com/volumes)
- [Configure a health check](https://docs.railway.com/deployments/healthchecks)
