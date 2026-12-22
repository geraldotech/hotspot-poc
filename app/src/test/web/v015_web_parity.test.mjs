import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';

function loadAppTestExports() {
  const appJsPath = path.resolve(process.cwd(), 'app/src/main/assets/web/app.js');
  const code = fs.readFileSync(appJsPath, 'utf8');

  const elements = new Map();
  const makeEl = (id) => ({
    id,
    textContent: '',
    innerHTML: '',
    value: '',
    checked: false,
    disabled: false,
    open: false,
    dataset: {},
    style: {},
    className: '',
    classList: {
      add() {},
      remove() {},
      toggle() {},
      contains() { return false; },
    },
    addEventListener() {},
    setAttribute() {},
    removeAttribute() {},
    appendChild() {},
    remove() {},
    querySelectorAll() { return []; },
    querySelector() { return null; },
  });

  const sandbox = {
    __GHM_ENABLE_TEST_EXPORTS__: true,
    console,
    Math,
    Date,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Set,
    Map,
    JSON,
    RegExp,
    Error,
    encodeURIComponent,
    decodeURIComponent,
    setTimeout: () => 0,
    clearTimeout: () => {},
    setInterval: () => 0,
    clearInterval: () => {},
    performance: { now: () => 1000 },
    navigator: { userAgent: 'NodeTest', clipboard: { writeText: async () => {} } },
    fetch: async () => ({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify({ authenticated: false }),
    }),
    window: {
      location: { origin: 'http://127.0.0.1:5050', host: '127.0.0.1:5050', hash: '#home' },
      history: { replaceState() {} },
      addEventListener() {},
      scrollTo() {},
    },
    document: {
      hidden: true,
      visibilityState: 'hidden',
      getElementById(id) {
        if (!elements.has(id)) elements.set(id, makeEl(id));
        return elements.get(id);
      },
      querySelectorAll() { return []; },
      querySelector() { return null; },
      createElement: (tag) => makeEl(tag),
      addEventListener() {},
    },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: 'app.js' });
  assert.ok(sandbox.__GHM_TEST__, 'Expected __GHM_TEST__ exports from app.js');
  return sandbox.__GHM_TEST__;
}

const api = loadAppTestExports();

test('v0.14 synthetic reload fixture reconciles to Allowed by policy / Pause access without attention flag', () => {
  const raw = {
    mac: '02:00:00:00:00:01',
    wifi_associated: true,
    association: 'ONLINE',
    desired_state: 'ACTIVE',
    desired_access: 'ALLOW',
    pause_reasons: [],
    operational_status: 'UNKNOWN',
    operation_status: 'APPLIED',
    native_api_call_status: 'CALL_SUCCEEDED',
    observed_native_state: 'CALL_SUCCEEDED_PAUSE_UNVERIFIED',
    native_enforcement: 'UNVERIFIED',
    enforcement_status: 'APPLIED_UNVERIFIED',
    offline_resume_pending: true,
    pending_native_action: 'RESUME',
    pending_action_halted: true,
    pending_action_attempts: 2,
  };

  const client = api.normClient(raw);
  const pres = api.presentClientState(client);
  assert.equal(pres.badgeLabel, 'Allowed by policy');
  assert.equal(pres.cta.label, 'Pause access');
  assert.equal(pres.cta.op, 'pause');
  assert.equal(pres.needsAttention, false);

  const rowHtml = api.renderHomeClientRow(client);
  assert.match(rowHtml, /Allowed by policy/);
  assert.match(rowHtml, /Pause access/);
  assert.doesNotMatch(rowHtml, /Retry release/);
  assert.doesNotMatch(rowHtml, /Release unconfirmed/);
});

test('in-flight operation renders disabled primary button and disables conflicting menu items', () => {
  const client = api.normClient({
    mac: '02:00:00:00:00:01',
    wifi_associated: true,
    association: 'ONLINE',
    desired_state: 'ACTIVE',
    operation_in_flight: true,
    pause_reasons: [],
  });
  const pres = api.presentClientState(client);
  assert.equal(pres.cta.disabled, true);
  assert.equal(pres.suppressConflictingActions, true);

  const rowHtml = api.renderHomeClientRow(client);
  assert.match(rowHtml, /\bdisabled\b/);
  const menuHtml = api.moreMenuHtml(client, pres);
  assert.match(menuHtml, /\bdisabled\b/);
});

test('fresh confirmed active overrides stale pending flags', () => {
  const client = api.normClient({
    mac: '02:00:00:00:00:01',
    wifi_associated: true,
    association: 'ONLINE',
    desired_state: 'ACTIVE',
    pause_reasons: [],
    observed_native_state: 'SHARING_ACTIVE',
    native_enforcement: 'CONFIRMED_ACTIVE',
    offline_resume_pending: true,
    pending_native_action: 'RESUME',
    pending_action_halted: true,
  });
  const pres = api.presentClientState(client);
  assert.equal(pres.badgeLabel, 'Active');
  assert.equal(pres.cta.label, 'Pause access');
  assert.equal(pres.needsAttention, false);
});

test('real contradictory paused state raises attention and Retry release', () => {
  const client = api.normClient({
    mac: '02:00:00:00:00:01',
    wifi_associated: true,
    association: 'ONLINE',
    desired_state: 'ACTIVE',
    pause_reasons: [],
    observed_native_state: 'PAUSED_VERIFIED',
    native_enforcement: 'CONFIRMED_PAUSED',
    pending_action_delivery_state: 'RETRY_ELIGIBLE',
    last_release_outcome: 'RESUME_FAILED',
  });
  const pres = api.presentClientState(client);
  assert.equal(pres.needsAttention, true);
  assert.equal(pres.cta.label, 'Retry release');
  assert.equal(pres.cta.op, 'resume');
});

test('normalizeEnforcementActive honors strict booleans and applied fallback', () => {
  assert.equal(api.normalizeEnforcementActive({ active: true, applied: false }), true);
  assert.equal(api.normalizeEnforcementActive({ active: false, applied: true }), false);
  assert.equal(api.normalizeEnforcementActive({ applied: true }), true);
  assert.equal(api.normalizeEnforcementActive({ applied: false }), false);
  assert.equal(api.normalizeEnforcementActive({ active: 'true', applied: 'true' }), false);
  assert.equal(api.normalizeEnforcementActive(null), false);
});

test('formatDurationMs, fmtBytesPair, and fmtRate format durations and unavailable values cleanly', () => {
  assert.equal(api.formatDurationMs(null), 'Unavailable');
  assert.equal(api.formatDurationMs(-10), 'Unavailable');
  assert.equal(api.formatDurationMs(45_000), '45s');
  assert.equal(api.formatDurationMs(125_000), '2m 5s');
  assert.equal(api.formatDurationMs(3 * 86_400_000 + 14 * 3_600_000 + 32 * 60_000), '3d 14h 32m');
  assert.equal(api.fmtBytesPair(null, 1000), 'Unavailable');
  assert.equal(api.fmtRate(null), 'Unavailable');
  assert.equal(api.fmtRate(0), '0 B/s');
  assert.equal(api.fmtRate(2048), '2.0 KB/s');
});
