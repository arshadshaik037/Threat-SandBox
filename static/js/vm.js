(() => {
  'use strict';
  const el = id => document.getElementById(id);
  let token = '';
  let generation = 0;
  let revision = 0;
  const stages = {
    preparing: 'Preparing the clean snapshot', starting: 'Starting Windows',
    guest_login: 'Checking guest login', copying: 'Copying the approved file',
    monitoring: 'Monitoring processes', collecting: 'Collecting guest logs',
    restoring: 'Restoring the snapshot', classifying: 'Evaluating the report'
  };
  const labels = {
    ...stages, queued: 'Request received', claimed: 'Worker claimed the job',
    completed: 'Completed', cancelled: 'Cancelled', expired: 'Expired',
    unknown: 'Worker timed out', needs_review: 'Review required',
    blocked: 'VM unavailable', waiting: 'Awaiting local approval',
    available: 'Online', offline: 'Offline'
  };
  const reasons = {
    ok: 'Monitoring completed. This alone does not establish that the file is safe.',
    rollback: 'Rollback could not be verified. Check the guest before reuse.',
    incomplete: 'Monitoring was interrupted or incomplete.',
    guest_login: 'Check the Windows guest credentials in the snapshot.',
    guest_service: 'Check Guest Additions and VBoxService.',
    transfer: 'The guest file transfer failed.',
    unconfirmed: 'The guest did not confirm process launch.',
    preflight: 'Review the local VM checks.',
    controller: 'Check the local controller and VM before reuse.'
  };

  function lock() {
    generation++;
    token = '';
    el('login').reset();
    el('submit').reset();
    el('history').replaceChildren();
    el('message').textContent = '';
    el('jobs').hidden = el('lock').hidden = true;
    el('login').hidden = false;
  }

  async function api(path, body) {
    const session = generation;
    const options = {
      credentials: 'omit', cache: 'no-store', redirect: 'error',
      headers: { Authorization: 'Bearer ' + token }
    };
    if (body) {
      options.method = 'POST';
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
    const response = await fetch('/api/vm/' + path, options);
    const data = await response.json();
    if (session !== generation) throw new Error('Queue locked.');
    if (response.status === 401) lock();
    if (!response.ok) throw new Error(data.message || 'Queue request failed.');
    return data;
  }

  function node(tag, text, style = '') {
    const n = document.createElement(tag);
    n.textContent = text;
    n.className = style;
    return n;
  }

  function infrastructure(worker, counts) {
    el('workerState').textContent = labels[worker.phase] || 'Unknown';
    el('workerState').className = !worker.online || worker.phase === 'blocked' ? 'warning' : '';
    el('lastSeen').textContent = worker.last_seen
      ? 'Last worker update ' + new Date(worker.last_seen * 1000).toLocaleString()
      : 'No worker has checked in yet.';
    el('workerHint').textContent = !worker.online
      ? 'Start the Windows worker to process requests. Web and static checks are still available.'
      : worker.phase === 'blocked' ? 'Check the Windows console for the failed VM check.'
      : 'One run at a time. The counts cover the last 24 hours.';
    for (const key of ['queued', 'running', 'completed']) el(key).textContent = counts[key] || 0;
    el('review').textContent = (counts.needs_review || 0) + (counts.unknown || 0);
  }

  function card(job, worker, open) {
    const article = node('article', '');
    article.dataset.job = job.id;
    const head = node('div', '', 'row');
    head.append(node('strong', job.state.replace('_', ' ').toUpperCase(),
      ['unknown', 'needs_review'].includes(job.state) ? 'warning' : ''),
      node('span', new Date(job.created * 1000).toLocaleString()));
    article.append(head, node('code', 'Job ' + job.id + ' · ' + job.size.toLocaleString() + ' bytes'),
      node('code', 'SHA-256 ' + job.sha256));
    if (job.state === 'queued') {
      const cancel = node('button', 'Cancel request', 'secondary');
      cancel.onclick = () => perform(cancel, async () => {
        await api('jobs/' + job.id + '/cancel', {});
        await refresh();
      });
      article.append(cancel);
    }
    if (job.state === 'unknown') article.append(node('p', 'The worker did not return a report. Check the guest before retrying.', 'warning'));
    if (job.state === 'running') {
      const index = Object.keys(stages).indexOf(worker.phase);
      if (worker.online && worker.job_id === job.id && index >= 0) {
        const progress = node('progress', '');
        progress.max = Object.keys(stages).length;
        progress.value = index + 1;
        progress.setAttribute('aria-label', 'Current analysis stage');
        article.append(node('p', 'Stage ' + progress.value + ' of ' + progress.max + ' · ' + labels[worker.phase]), progress);
      } else {
        article.append(node('p', 'Awaiting a worker update. Check the guest before retrying.', 'warning'));
      }
    }
    if (job.result) {
      const r = job.result;
      article.append(node('p', [
        r.launched ? 'Launch confirmed' : 'Launch unconfirmed',
        r.process_count + ' process records',
        r.disrupted ? 'Guest stopped' : '',
        r.rollback_verified ? 'Rollback verified' : 'Rollback unconfirmed'
      ].filter(Boolean).join(' · ')), node('p', reasons[r.reason]));
      article.append(node('p', r.prediction
        ? 'Behavioral Random Forest · ' + r.prediction + ' · ' + r.confidence.toFixed(1) + '% model confidence'
        : 'Behavioral model verdict unavailable.'));
    }
    const trail = node('details', '');
    const list = node('ol', '');
    for (const event of job.events) list.append(node('li',
      new Date(event.recorded * 1000).toLocaleString() + ' · ' + (labels[event.event] || event.event)));
    trail.open = open.has(job.id);
    trail.append(node('summary', 'Job history'), list);
    article.append(trail);
    return article;
  }

  async function refresh() {
    const serial = ++revision;
    const { jobs, worker, counts } = await api('jobs');
    if (serial !== revision) return;
    infrastructure(worker, counts);
    const open = new Set(Array.from(document.querySelectorAll('#history details[open]'), d => d.parentElement.dataset.job));
    el('history').replaceChildren(...jobs.map(job => card(job, worker, open)));
    if (!jobs.length) el('history').append(node('p', 'No requests in the last 24 hours.'));
    el('login').hidden = true;
    el('jobs').hidden = el('lock').hidden = false;
  }

  async function perform(button, action) {
    button.disabled = true;
    el('message').textContent = '';
    try { await action(); }
    catch (err) { el('message').textContent = err.message; }
    finally { button.disabled = false; }
  }

  el('login').onsubmit = event => {
    event.preventDefault();
    token = el('key').value.trim();
    el('key').value = '';
    perform(event.submitter, refresh);
  };
  el('submit').onsubmit = event => {
    event.preventDefault();
    const session = generation;
    perform(event.submitter, async () => {
      const file = el('sample').files[0];
      if (!file || !/\.exe$/i.test(file.name) || !file.size || file.size > 50 * 1024 * 1024)
        throw new Error('Choose an .exe up to 50 MiB.');
      const bytes = await file.arrayBuffer();
      if (new Uint8Array(bytes)[0] !== 77 || new Uint8Array(bytes)[1] !== 90)
        throw new Error('Missing Windows executable header.');
      const digest = await crypto.subtle.digest('SHA-256', bytes);
      if (generation !== session) return;
      const sha256 = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
      await api('jobs', { sha256, size: file.size });
      el('submit').reset();
      await refresh();
    });
  };
  el('lock').onclick = lock;
  el('refresh').onclick = () => perform(el('refresh'), refresh);
  window.addEventListener('pagehide', lock);
  setInterval(() => {
    if (token && !document.hidden && !el('jobs').hidden)
      refresh().catch(err => { el('message').textContent = err.message; });
  }, 10000);
})();
