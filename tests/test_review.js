const test = require('node:test');
const assert = require('node:assert/strict');
const { build, display } = require('../static/js/review.js');

test('a proxy capture makes no claim about direct origin TLS', () => {
  const brief = build('url', {
    origin_details: { hostname: 'example.test', http_status: 403 },
    ssl_certificate: { verification_method: 'proxy', is_https: true, is_valid: null }
  });
  assert.match(brief.observed, /HTTP 403/);
  assert.match(brief.inferred, /proxy/);
  assert.doesNotMatch(brief.inferred, /passed verification|verification did not succeed/);
});

test('a returned page with a zero score differs from a missing response', () => {
  const input = {
    origin_details: { hostname: 'example.test', http_status: 200, input_url: 'https://example.test/private?secret=1' },
    security_headers: { score: 0, audit: { CSP: { status: 'WARN' } } },
    visual_snapshot: { screenshot_url: '/private.png' }
  };
  const completed = build('url', input);
  assert.match(completed.inferred, /0\/100/);
  assert.doesNotMatch(JSON.stringify(completed), /private|secret/);
  input.origin_details.http_status = 0;
  const missing = build('url', input);
  assert.match(missing.inferred, /unavailable/);
  assert.doesNotMatch(missing.inferred, /0\/100/);
});

test('a rule result does not turn into a calibrated model probability', () => {
  const brief = build('file', {
    filename: 'private.txt', sha256: 'a'.repeat(64), analysis_mode: 'static_fallback',
    classification: { model_source: 'Static_Heuristic_Fallback', prediction: 'BENIGN', confidence: 85 },
    telemetry: { raw_log: 'private log', processes: ['private process'] }
  });
  assert.match(brief.inferred, /rule/);
  assert.match(brief.unknown, /No guest log/);
  assert.equal(brief.reference, 'a'.repeat(64));
  assert.doesNotMatch(JSON.stringify(brief), /private|85%|benign/i);
});

test('a PE prediction remains distinct from a guest observation', () => {
  const brief = build('file', {
    analysis_mode: 'ember_pe_static', pe_analysis: { num_sections: 4, num_import_funcs: 27 },
    classification: { prediction: 'MALICIOUS', model_source: 'EMBER2024_Win64_LightGBM' }
  });
  assert.match(brief.observed, /4 sections and 27 imported functions/);
  assert.match(brief.inferred, /PE model predicted malicious/);
  assert.match(brief.unknown, /Runtime effects/);
});

test('an interrupted guest is distinguished from an ordinary guest report', () => {
  const result = { analysis_mode: 'dynamic_vm', telemetry: { processes: ['a', 'b'] } };
  assert.match(build('file', result).observed, /2 distinct/);
  result.guest_disrupted = true;
  assert.match(build('file', result).unknown, /interruption/);
});

test('an error cannot be downloaded as a completed review', () => {
  assert.equal(build('file', { status: 'error' }), null);
  assert.match(build('file', { static_check_failed: true }).inferred, /failed/);
  assert.match(build('file', { classification: { no_known_features: true } }).inferred, /no familiar/);
});

test('examples cannot export and rendering treats a reference as plain text', () => {
  const fields = {};
  const panel = { querySelector: key => fields[key] ||= {} };
  const brief = build('url', { origin_details: { hostname: '<example>' } });
  display(panel, brief, true);
  const button = fields['[data-field="download"]'];
  assert.equal(button.hidden, true);
  assert.equal(button.onclick, null);
  assert.equal(fields['[data-field="reference"]'].textContent, '<example>');
  display(panel, brief);
  assert.equal(button.hidden, false);
  assert.equal(typeof button.onclick, 'function');
  display(panel, null);
  assert.equal(panel.hidden, true);
});
