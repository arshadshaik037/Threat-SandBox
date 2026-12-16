/* Construct an export from selected facts. Raw logs and full URLs stay out of the brief. */
const ReviewBrief = (() => {
  function web(result) {
    const page = result.origin_details || {};
    const tls = result.ssl_certificate || {};
    const headers = result.security_headers || {};
    const responded = page.http_status > 0;
    const captured = Boolean(result.visual_snapshot?.screenshot_url);
    const origin = page.hostname || 'Unknown host';
    const counts = Object.values(headers.audit || {});
    const passed = counts.filter(item => item.status === 'PASS').length;
    const observed = responded
      ? `HTTP ${page.http_status} with ${page.redirects_count || 0} ${page.redirects_count === 1 ? 'redirect' : 'redirects'}. ${captured ? 'A screenshot was saved.' : 'No screenshot was saved.'}`
      : 'The browser returned no HTTP response.';
    const certificate = tls.verification_method === 'proxy'
      ? 'The response came through a proxy. Direct origin TLS was not checked.'
      : !tls.is_https ? 'The address uses HTTP.'
      : tls.is_valid ? 'The TLS certificate passed verification.' : 'TLS verification did not succeed.';
    const grade = responded && Number.isFinite(headers.score)
      ? `Headers scored ${headers.score}/100. ${passed} of ${counts.length} checks passed.`
      : 'The header grade is unavailable.';
    const unknown = !responded ? 'Page content and header coverage could not be confirmed.'
      : 'Resources on other hosts may be missing. The grade cannot tell you whether the page is trustworthy.';
    return {
      kind: 'Web origin', reference: origin, observed,
      inferred: `${certificate} ${grade}`, unknown
    };
  }

  function file(result) {
    const guest = result.analysis_mode === 'dynamic_vm';
    const interrupted = guest && result.guest_disrupted;
    const cls = result.classification || {};
    const pe = result.pe_analysis;
    const events = result.telemetry?.processes?.length || 0;
    const source = {
      'Behavioral_RandomForest': 'The text model',
      'EMBER2024_Win64_LightGBM': 'The PE model',
      'EMBER2024_Win64_LightGBM+VM': 'The PE model with guest context'
    }[cls.model_source];
    const observed = interrupted ? 'The guest became unreachable during monitoring.'
      : guest ? `The guest log lists ${events} distinct process entries.`
      : pe ? `The PE parser recorded ${pe.num_sections} sections and ${pe.num_import_funcs} imported functions.`
      : 'The static check searched the filename and up to 16 MiB of content.';
    const inferred = result.static_check_failed && !source ? 'The pattern check failed. No conclusion can be drawn from it.'
      : cls.model_source === 'Static_Heuristic_Fallback' ? 'No configured command pattern matched. This result comes from a rule.'
      : cls.no_known_features ? 'The model found no familiar features to score.'
      : source && ['BENIGN', 'MALICIOUS'].includes(cls.prediction)
        ? `${source} predicted ${cls.prediction.toLowerCase()}. This is a classification of the available evidence.`
        : 'There was insufficient evidence for a classification.';
    const unknown = interrupted ? 'The reason for the interruption and any later activity are unknown.'
      : guest ? 'Activity outside the monitoring window or missing from the logs remains unknown.'
      : 'No guest log supports this result. Runtime effects cannot be determined from these checks.';
    return {
      kind: 'File', reference: result.sha256 || 'Digest unavailable',
      mode: result.analysis_mode, observed, inferred, unknown
    };
  }

  function build(kind, result) {
    if (!result || result.status === 'error') return null;
    const summary = kind === 'url' ? web(result) : file(result);
    return { ...summary, recorded: result.timestamp || null };
  }

  function display(panel, brief, sample = false) {
    panel.hidden = !brief;
    if (!brief) return;
    const field = name => panel.querySelector('[data-field="' + name + '"]');
    for (const key of ['observed', 'inferred', 'unknown', 'reference']) {
      field(key).textContent = brief[key];
    }
    field('caption').textContent = sample ? 'Example brief' : 'Review brief';
    field('hint').textContent = sample ? 'Illustration only. No website was contacted for this example.'
      : brief.kind === 'File' ? 'The export includes the file digest and omits the filename and raw logs.'
      : 'The export includes the hostname and omits URL paths, queries and screenshots.';
    const download = field('download');
    download.hidden = sample;
    download.onclick = sample ? null : () => {
      const file = new Blob([JSON.stringify(brief, null, 2) + '\n'], { type: 'application/json' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(file);
      link.download = 'threat-sandbox-' + (brief.mode || 'web') + '-' + Date.now() + '.json';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    };
  }

  return { build, display };
})();

if (typeof module !== 'undefined') module.exports = ReviewBrief;
