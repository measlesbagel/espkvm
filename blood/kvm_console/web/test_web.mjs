#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ESP-KVM contributors
// SPDX-License-Identifier: Apache-2.0
//
// Unit tests for the modular ESP-KVM Blood WASM console:
// 1. Assembly produces valid self-contained plain-ASCII HTML and syntactically valid JS.
// 2. Zero missing element references ($('id') / getElementById('id')) against index.html.
// 3. All 179 legacy element IDs are preserved in index.html.
// 4. Architecture boundaries: only wasm_bridge.js touches linear memory/alloc/TextEncoder;
//    store/api/transports do not query the DOM; zero blocking confirm()/prompt() calls.
// 5. Optional live integration check of wasm_bridge.js against compiled next.wasm.gz.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { assembleHtml } from './assemble.mjs';

const WEB_DIR = path.dirname(fileURLToPath(import.meta.url));
const assert = (cond, msg) => {
  if (!cond) throw new Error('FAIL: ' + msg);
};

// 1. Assemble to temp file & verify HTML + JS syntax
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kvm-web-test-'));
const outFile = path.join(tmpDir, 'next.html');
const { html, js, jsFiles } = assembleHtml(WEB_DIR);
fs.writeFileSync(outFile, html, 'utf8');

assert(html.startsWith('<!doctype html>'), 'html starts with doctype');
assert(html.includes('<style>') && html.includes('</style>'), 'html has style block');
assert(html.includes('<script>') && html.includes('</script>'), 'html has script block');
assert(!html.includes('/*__INLINE_CSS__*/'), 'no leftover CSS marker');
assert(!html.includes('/*__INLINE_JS__*/'), 'no leftover JS marker');

for (let i = 0; i < html.length; i++) {
  assert(html.charCodeAt(i) <= 0x7f, `non-ASCII char in assembled HTML at ${i}`);
}

const scriptMatch = html.match(/<script>\s*([\s\S]*?)\s*<\/script>/);
assert(Boolean(scriptMatch), 'extracted inline script');
new vm.Script(scriptMatch[1], { filename: 'assembled-next.js' });

// 2. Collect all IDs from index.html and verify zero missing references
const indexHtml = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
const htmlIds = new Set([...indexHtml.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));
assert(htmlIds.size >= 179, `expected >= 179 IDs in index.html, got ${htmlIds.size}`);

// Verify no duplicate IDs in index.html
const allIdMatches = [...indexHtml.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]);
assert(allIdMatches.length === htmlIds.size, 'duplicate id attributes found in index.html');

const refIds = new Set();
for (const rel of jsFiles) {
  const src = fs.readFileSync(path.join(WEB_DIR, rel), 'utf8');
  for (const m of src.matchAll(/\$\(\s*['"]([^'"]+)['"]\s*\)/g)) refIds.add(m[1]);
  for (const m of src.matchAll(/getElementById\(\s*['"]([^'"]+)['"]\s*\)/g)) refIds.add(m[1]);
}
const missingIds = [...refIds].filter(id => !htmlIds.has(id));
assert(missingIds.length === 0, `missing element IDs referenced in JS: ${missingIds.join(', ')}`);

// Verify every single original console element ID is preserved
const REQUIRED_IDS = [
  'wasm-pill', 'ws-pill', 'ctrl-pill', 'usb-pill', 'vid-pill', 'sys-pill',
  'auth-pill', 'btn-auth-action', 'parity-pill', 'auth-modal', 'btn-auth-close',
  'auth-form', 'auth-user', 'auth-pass', 'auth-code-wrap', 'auth-code', 'auth-err',
  'btn-auth-submit', 'btn-auth-oidc', 'btn-takeover', 'btn-cad', 'btn-release',
  'btn-rel-mouse', 'btn-toggle-stream', 'btn-keyframe', 'btn-fullscreen', 'stage',
  'video-canvas', 'stage-msg', 'kbd-pill', 'dec-pill', 'led-num', 'led-caps',
  'led-scroll', 'btn-bar-wol', 'btn-bar-usbwake', 'btn-bar-hdmi', 'sidebar-tabs',
  'tab-control', 'paste-pill', 'paste-input', 'btn-paste-send', 'btn-paste-clear',
  'chord-pill', 'chord-input', 'btn-chord-send', 'btn-wol', 'btn-usb-wake',
  'btn-usb-reattach', 'btn-hdmi-reconnect', 'action-note', 'tab-serial', 'ser-pill',
  'ser-vt-pill', 'ser-size', 'btn-ser-connect', 'btn-ser-clear', 'btn-ser-reset',
  'ser-meta', 'ser-term', 'ser-input', 'btn-ser-send', 'btn-ser-ctrlc',
  'btn-ser-ctrld', 'btn-ser-ctrlz', 'btn-ser-esc', 'btn-ser-nl', 'tab-usb',
  'btn-hs', 'btn-fs', 'btn-preset-live', 'btn-preset-hid', 'btn-preset-all',
  'fn-grid', 'in-txt', 'in-bar', 'fifo-txt', 'fifo-bar', 'trim-note',
  'btn-media-eject', 'btn-media-refresh', 'media-url-input', 'btn-media-url',
  'bmedia-pill', 'bmedia-file', 'bmedia-cdrom', 'btn-bmedia-serve', 'btn-bmedia-stop',
  'media-note', 'tab-auto', 'btn-auto-refresh', 'notify-pill', 'hook-pill',
  'ntfy-pill', 'mqtt-pill', 'btn-notify-test-all', 'btn-notify-test-hook',
  'btn-notify-test-ntfy', 'notify-note', 'btn-rb-stop', 'rb-select', 'btn-rb-run',
  'sc-select', 'btn-sc-run', 'auto-status', 'cron-pill', 'cron-input', 'cron-note',
  'rb-lang-pill', 'rb-input', 'tab-security', 'btn-sec-refresh', 'mcp-tok-pill',
  'mcp-scope-input', 'mcp-scope-power', 'btn-mcp-create', 'btn-mcp-revoke',
  'mcp-tok-note', 'view-tok-pill', 'btn-vtok-create', 'btn-vtok-revoke', 'vtok-note',
  'tfa-pill', 'btn-tfa-begin', 'btn-tfa-disable', 'tfa-enroll-box', 'tfa-qr',
  'tfa-secret-txt', 'tfa-pass', 'tfa-code', 'btn-tfa-enable', 'tfa-note',
  'oidc-clock-pill', 'oidc-json', 'oidc-pass', 'btn-oidc-save', 'btn-oidc-clear',
  'oidc-note', 'pw-cur', 'pw-next', 'btn-pw-save', 'tls-pill', 'sec-note',
  'tab-settings', 'btn-prof-refresh', 'prof-select', 'btn-prof-select',
  'set-dirty-pill', 'btn-set-reload', 'btn-set-save', 'set-search', 'set-sections',
  'pin-conflict-note', 'set-note', 'set-list', 'tab-logs', 'btn-refresh',
  'btn-sys-restart', 'sys-kv', 'ota-slots-row', 'trial-bar', 'trial-pill',
  'btn-ota-keep', 'btn-ota-rollback', 'dump-bar', 'dump-pill', 'btn-dump-erase',
  'ota-trial-chk', 'ota-file', 'btn-ota-upload', 'ota-prog-wrap', 'ota-prog-label',
  'ota-prog-pct', 'ota-prog-bar', 'ota-note', 'btn-log-refresh', 'btn-ocr-refresh',
  'log-filter', 'log-box',
];
const missingRequired = REQUIRED_IDS.filter(id => !htmlIds.has(id));
assert(missingRequired.length === 0, `missing legacy IDs: ${missingRequired.join(', ')}`);

// 3. Enforce architecture boundaries
for (const rel of jsFiles) {
  const src = fs.readFileSync(path.join(WEB_DIR, rel), 'utf8');
  if (rel !== 'src/wasm_bridge.js') {
    for (const forbidden of ['blood_alloc', 'blood_free', 'wasm.memory', 'TextEncoder', 'TextDecoder']) {
      assert(!src.includes(forbidden), `${rel} must not reference ${forbidden}`);
    }
  }
  if (rel === 'src/store.js' || rel === 'src/api.js' || rel === 'src/transports.js') {
    assert(!src.includes('document.'), `${rel} must not touch document`);
    assert(!src.includes('getElementById'), `${rel} must not query DOM`);
  }
  assert(!/(?<![.\w])(?:window\.)?(?:confirm|prompt)\s*\(/.test(src), `${rel} must not call blocking confirm()/prompt()`);
}

// 4. Live WASM bridge facade verification (if compiled next.wasm.gz is available)
const wasmArg = process.argv[2] || path.resolve(WEB_DIR, '../../../components/kvm_web/assets/next.wasm.gz');
let wasmChecked = false;
if (fs.existsSync(wasmArg)) {
  let wasmBytes = fs.readFileSync(wasmArg);
  if (wasmArg.endsWith('.gz')) wasmBytes = zlib.gunzipSync(wasmBytes);
  const bridgeSrc = fs.readFileSync(path.join(WEB_DIR, 'src/wasm_bridge.js'), 'utf8');
  const ctx = vm.createContext({
    WebAssembly,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Int32Array,
    Uint32Array,
    BigUint64Array,
    BigInt,
    Math,
    Array,
    Object,
    Error,
    Number,
  });
  const { KVM_PROTO, createWasmBridgeFromBytes } = vm.runInContext(
    bridgeSrc + '\n({ KVM_PROTO, createWasmBridgeFromBytes });',
    ctx
  );
  const bridge = await createWasmBridgeFromBytes(wasmBytes);
  assert(bridge.abi === 7, `bridge abi=${bridge.abi}`);
  assert(bridge.usb.fnLabel(4) === 'Mass Storage', 'usb fnLabel');
  assert(bridge.ws.controlLabel(1) === 'Control: you', 'ws controlLabel');
  assert(bridge.ws.updatePhaseLabel(1) === 'Verifying', 'ws updatePhaseLabel');
  assert(bridge.video.h264FmtAvc1(0x42e028) === 'avc1.42e028', 'video avc1');
  assert(bridge.video.stepSeq(true, 0, 2) === 1, 'video stepSeq gap from 0');
  assert(bridge.media.stateLabel(4) === 'Ejected', 'media stateLabel');
  assert(bridge.media.readValid(100000, 4096n, 65536) === true, 'media readValid');
  assert(bridge.validate.pasteAsciiBadCount('a\u{1F680}b\r\n') === 1, 'paste emoji + CR');
  assert(bridge.validate.cronValidate('*/15 * * * *').rc === 0, 'cron valid');
  assert(bridge.format.bytes(1536) === '1.5 KiB', 'fmt bytes');
  assert(bridge.format.duration(3660) === '1h 1m', 'fmt duration');
  assert(bridge.settings.evalShowIf({ key: 'k', in: [1, 3] }, () => 3) === true, 'showIf in');
  assert(bridge.settings.evalShowIf({ key: 'k', notIn: [1, 3] }, () => 3) === false, 'showIf notIn');
  assert(bridge.vt.ensureInit(24, 80) === true, 'vt init');
  const feedRes = bridge.vt.feed('\x1b[32mHI\x1b[0m\x1b[6n');
  assert(feedRes.ok && feedRes.reply && feedRes.reply.length > 0, 'vt feed + reply');
  const upSeq = bridge.vt.encodeDomKey('ArrowUp', 0);
  assert(upSeq && upSeq.length === 3 && upSeq[0] === 27 && upSeq[2] === 65, 'vt encodeDomKey');

  // 5. Behavioral regression tests for store + transports
  const storeSrc = fs.readFileSync(path.join(WEB_DIR, 'src/store.js'), 'utf8');
  const transportsSrc = fs.readFileSync(path.join(WEB_DIR, 'src/transports.js'), 'utf8');
  const sentFrames = [];
  const fakeSockets = [];
  class FakeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = FakeWebSocket.OPEN;
      this.listeners = new Map();
      fakeSockets.push(this);
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    emit(type, ev) {
      for (const fn of (this.listeners.get(type) || [])) fn(ev);
    }
    send(data) { sentFrames.push({ sock: this, data: new Uint8Array(data) }); }
    close() {
      if (this.readyState === FakeWebSocket.CLOSED) return;
      this.readyState = FakeWebSocket.CLOSED;
      this.emit('close', {});
    }
  }
  const tCtx = vm.createContext({
    WebSocket: FakeWebSocket,
    Uint8Array,
    ArrayBuffer,
    BigInt,
    Math,
    Map,
    Set,
    Object,
    Array,
    Error,
    Number,
    String,
    Boolean,
    location: { protocol: 'https:', host: 'kvm.local' },
    performance: { now: () => 1000 },
    crypto: { getRandomValues: arr => arr.fill(0x5a) },
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    KVM_PROTO,
  });
  vm.runInContext(storeSrc, tCtx);
  const { ControlTransport, VideoTransport, MediaTransport } = vm.runInContext(
    transportsSrc + '\n({ ControlTransport, VideoTransport, MediaTransport });',
    tCtx
  );

  const store = tCtx.createStore();
  let subFired = 0;
  const unsub = store.subscribe('ws', () => { subFired++; });
  store.update('ws', { txCount: 1 });
  assert(subFired === 1 && store.get('ws').txCount === 1, 'store update/subscribe');
  unsub();

  // ControlTransport: OTA phase label + chord timer cancellation
  const ctrl = new ControlTransport({ store, getBridge: () => bridge });
  ctrl.connect();
  const ctrlSock = fakeSockets.at(-1);
  ctrlSock.emit('open', {});
  const updMsg = new Uint8Array([0x84, 1, 55]).buffer;
  ctrlSock.emit('message', { data: updMsg });
  assert(store.get('ws').statusText === 'OTA Verifying (55%)', `ctrl OTA label got ${store.get('ws').statusText}`);
  assert(ctrl.sendParsedChord('ctrl+alt+del') === true, 'ctrl chord 1');
  assert(ctrl.chordReleaseTimer !== null, 'ctrl chord timer armed');
  ctrl.sendReleaseAll();
  assert(ctrl.chordReleaseTimer === null, 'ctrl chord timer cancelled on release');
  ctrl.close();

  // VideoTransport: monotonic PTS unwrap + immediate decText update on first frame
  const vid = new VideoTransport({ store, getBridge: () => bridge, onFrame: () => {} });
  const p1 = vid._nextMonotonicPtsUs(65500);
  const p2 = vid._nextMonotonicPtsUs(10);
  assert(p2 > p1 && (p2 - p1) === 46000, `video pts wrap expected +46000us, got ${p2 - p1}`);
  vid._noteFrameDrawn('H.264', 1920, 1080);
  assert(store.get('video').decText.includes('H.264 1920x1080'), `video immediate decText got ${store.get('video').decText}`);
  vid.close();

  // MediaTransport: token retention for same file + unexpected close resets pill to Idle
  const media = new MediaTransport({ store, getBridge: () => bridge, onMediaChanged: () => {} });
  const fakeFile = {
    name: 'boot.iso',
    size: 4096,
    lastModified: 12345,
    slice: () => ({ arrayBuffer: async () => new Uint8Array(512).buffer }),
  };
  media.start(fakeFile, true);
  const tok1 = new Uint8Array(media.token);
  const mSock1 = fakeSockets.at(-1);
  mSock1.emit('open', {});
  mSock1.emit('message', { data: new Uint8Array([0x82, 0]).buffer });
  assert(store.get('media').pillText.startsWith('Serving'), 'media serving pill');
  mSock1.close();
  assert(store.get('media').pillText === 'Idle', `media unexpected close resets to Idle, got ${store.get('media').pillText}`);
  media.start(fakeFile, true);
  assert(media.token.every((b, idx) => b === tok1[idx]), 'media retains token across reconnect for same file');
  media.close();

  bridge.dispose();
  wasmChecked = true;
}

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log(
  `PASS web console (${html.length} B HTML, ${js.length} B JS, ${refIds.size}/${htmlIds.size} IDs verified, wasm bridge: ${wasmChecked ? 'verified' : 'skipped'})`
);
