// SPDX-FileCopyrightText: 2026 ESP-KVM contributors
// SPDX-License-Identifier: Apache-2.0

// Modular per-region UI views and application bootstrap.

const $ = id => document.getElementById(id);

function setPill(el, text, tone) {
  if (!el) return;
  el.textContent = text;
  el.className = 'pill' + (tone ? ' ' + tone : '');
}

function setNote(el, text, tone) {
  if (!el) return;
  el.textContent = text;
  el.className = 'note' + (tone ? ' ' + tone : '');
}

// --- Region: Non-blocking confirmation / prompt modal ---
function createModalView() {
  const modal = $('dialog-modal');
  const titleEl = $('dialog-title');
  const msgEl = $('dialog-message');
  const fieldsEl = $('dialog-fields');
  const errEl = $('dialog-err');
  const form = $('dialog-form');
  const okBtn = $('dialog-ok');
  const cancelBtn = $('dialog-cancel');
  const closeBtn = $('dialog-close');

  let active = null;

  function dismiss(result) {
    if (!active) return;
    const { resolve } = active;
    active = null;
    modal.hidden = true;
    fieldsEl.textContent = '';
    fieldsEl.hidden = true;
    errEl.hidden = true;
    errEl.textContent = '';
    resolve(result);
  }

  cancelBtn.addEventListener('click', () => dismiss(active && active.kind === 'confirm' ? false : null));
  closeBtn.addEventListener('click', () => dismiss(active && active.kind === 'confirm' ? false : null));
  modal.addEventListener('click', ev => {
    if (ev.target === modal) dismiss(active && active.kind === 'confirm' ? false : null);
  });
  modal.addEventListener('keydown', ev => {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      dismiss(active && active.kind === 'confirm' ? false : null);
    }
  });

  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (!active) return;
    if (active.kind === 'confirm') {
      dismiss(true);
      return;
    }
    const out = {};
    for (const f of active.inputs) {
      const val = f.input.value;
      if (f.required && !val.trim()) {
        errEl.textContent = `${f.label} is required.`;
        errEl.hidden = false;
        f.input.focus();
        return;
      }
      out[f.name] = f.trim ? val.trim() : val;
    }
    dismiss(out);
  });

  function confirmDialog(opts) {
    if (active) dismiss(active.kind === 'confirm' ? false : null);
    const o = opts || {};
    titleEl.textContent = o.title || 'Confirm';
    msgEl.textContent = o.message || '';
    fieldsEl.textContent = '';
    fieldsEl.hidden = true;
    errEl.hidden = true;
    okBtn.textContent = o.okLabel || 'Confirm';
    okBtn.className = o.danger ? 'danger' : 'active';
    modal.hidden = false;
    okBtn.focus();
    return new Promise(resolve => {
      active = { kind: 'confirm', resolve, inputs: [] };
    });
  }

  function promptDialog(opts) {
    if (active) dismiss(active.kind === 'confirm' ? false : null);
    const o = opts || {};
    titleEl.textContent = o.title || 'Input Required';
    msgEl.textContent = o.message || '';
    fieldsEl.textContent = '';
    fieldsEl.hidden = false;
    errEl.hidden = true;
    okBtn.textContent = o.okLabel || 'Submit';
    okBtn.className = o.danger ? 'danger' : 'active';

    const inputs = [];
    for (const f of (o.fields || [])) {
      const lbl = document.createElement('label');
      lbl.className = 'set-row';
      const hd = document.createElement('span');
      hd.className = 'set-hd';
      hd.textContent = f.label || f.name;
      const inp = document.createElement('input');
      inp.type = f.type || 'text';
      inp.placeholder = f.placeholder || '';
      if (f.value != null) inp.value = String(f.value);
      if (f.required) inp.required = true;
      if (f.autocomplete) inp.autocomplete = f.autocomplete;
      lbl.append(hd, inp);
      fieldsEl.append(lbl);
      inputs.push({ name: f.name, label: f.label || f.name, input: inp, required: Boolean(f.required), trim: Boolean(f.trim) });
    }

    modal.hidden = false;
    if (inputs.length) inputs[0].input.focus();
    else okBtn.focus();

    return new Promise(resolve => {
      active = { kind: 'prompt', resolve, inputs };
    });
  }

  return { confirm: confirmDialog, prompt: promptDialog };
}

// --- Region: Header status pills ---
function createHeaderView({ store, getBridge }) {
  const wasmPill = $('wasm-pill');
  const wsPill = $('ws-pill');
  const ctrlPill = $('ctrl-pill');
  const usbPill = $('usb-pill');
  const vidPill = $('vid-pill');
  const sysPill = $('sys-pill');
  const parityPill = $('parity-pill');
  const authPill = $('auth-pill');
  const authBtn = $('btn-auth-action');

  store.subscribe('wasm', w => {
    if (w.error) {
      setPill(wasmPill, 'WASM failed', 'bad');
    } else if (w.ready) {
      const bridge = getBridge();
      const sizeStr = bridge ? bridge.format.bytes(w.byteLength) : `${(w.byteLength / 1024).toFixed(1)} KiB`;
      setPill(wasmPill, `Blood WASM v${w.abi} (${sizeStr})`, 'ok');
    } else {
      setPill(wasmPill, 'WASM: loading...', 'ok');
    }
  });

  store.subscribe('ws', s => {
    setPill(wsPill, s.statusText, s.statusTone);
    setPill(ctrlPill, s.controlText, s.controlTone);
    setPill(usbPill, s.usbText, s.usbTone);
  });

  store.subscribe('video', v => {
    setPill(vidPill, v.signalText, v.signalTone);
  });

  store.subscribe('system', s => {
    setPill(sysPill, s.pillText, s.pillTone);
  });

  store.subscribe('usb', u => {
    setPill(parityPill, u.parityText, u.parityTone);
  });

  store.subscribe('auth', a => {
    if (!a.loaded || !a.required) {
      authPill.hidden = true;
      authBtn.hidden = true;
      return;
    }
    authPill.hidden = false;
    authBtn.hidden = false;
    if (a.authenticated) {
      setPill(authPill, `${a.user || 'admin'}${a.viewOnly ? ' (view)' : ''}`, 'ok');
      authBtn.textContent = 'Sign Out';
    } else {
      setPill(authPill, 'Signed out', 'warn');
      authBtn.textContent = 'Sign In';
    }
  });
}

// --- Region: Auth modal & session management ---
function createAuthView({ store, api, onAuthenticated, onSignedOut }) {
  const modal = $('auth-modal');
  const form = $('auth-form');
  const userIn = $('auth-user');
  const passIn = $('auth-pass');
  const codeWrap = $('auth-code-wrap');
  const codeIn = $('auth-code');
  const errBox = $('auth-err');
  const oidcBtn = $('btn-auth-oidc');
  const closeBtn = $('btn-auth-close');
  const actionBtn = $('btn-auth-action');

  function renderAuth(a) {
    modal.hidden = !a.modalOpen;
    // Reset 2FA code input visibility in BOTH directions.
    codeWrap.hidden = !(a.twoFactor || a.needCode);
    if (a.oidc) {
      oidcBtn.hidden = false;
      oidcBtn.textContent = `Sign in with ${a.oidc}`;
    } else {
      oidcBtn.hidden = true;
    }
    errBox.hidden = !a.error;
    errBox.textContent = a.error || '';
  }

  store.subscribe('auth', renderAuth);

  async function refreshAuthSession() {
    try {
      const s = await api.getJson('/api/v1/auth/session');
      if (s && s._auth) return store.get('auth');
      const required = Boolean(s.required);
      const authenticated = !required || Boolean(s.authenticated);
      const next = store.update('auth', {
        loaded: true,
        required,
        authenticated,
        user: s.user || '',
        viewOnly: Boolean(s.viewOnly),
        twoFactor: Boolean(s.twoFactor),
        oidc: s.oidc || '',
        needCode: false,
        modalOpen: required && !authenticated,
        error: '',
      });
      return next;
    } catch (_) {
      return store.get('auth');
    }
  }

  async function startOidcLogin() {
    store.update('auth', { error: '' });
    try {
      const data = await api.postJson('/api/v1/auth/oidc/start', {}, { suppressAuthHook: true });
      if (!data.url) {
        store.update('auth', { error: data.error || 'OIDC start returned no URL' });
        return;
      }
      location.href = data.url;
    } catch (err) {
      store.update('auth', { error: err.message });
    }
  }

  async function submitLogin(ev) {
    ev.preventDefault();
    store.update('auth', { error: '' });
    const payload = {
      user: userIn.value.trim(),
      password: passIn.value,
      code: codeIn.value.trim(),
      now: Math.floor(Date.now() / 1000),
    };
    try {
      await api.postJson('/api/v1/auth/login', payload, { suppressAuthHook: true });
      passIn.value = '';
      codeIn.value = '';
      store.update('auth', { modalOpen: false, error: '', needCode: false });
      const sess = await refreshAuthSession();
      if (sess.authenticated && typeof onAuthenticated === 'function') {
        onAuthenticated(sess);
      }
    } catch (err) {
      const needCode = Boolean(err.data && err.data.needCode);
      store.update('auth', prev => ({
        error: err.message,
        needCode: prev.needCode || needCode,
      }));
    }
  }

  form.addEventListener('submit', submitLogin);
  oidcBtn.addEventListener('click', startOidcLogin);
  closeBtn.addEventListener('click', () => store.update('auth', { modalOpen: false }));
  actionBtn.addEventListener('click', async () => {
    const a = store.get('auth');
    if (a.authenticated) {
      try {
        await api.postJson('/api/v1/auth/logout');
      } catch (_) {}
      if (typeof onSignedOut === 'function') onSignedOut();
      await refreshAuthSession();
    } else {
      store.update('auth', { modalOpen: true, error: '' });
    }
  });

  return { refreshAuthSession };
}

// --- Region: Video stage & HID pointer/keyboard capture ---
function createStageView({ store, controlTransport, videoTransport, onAction }) {
  const stage = $('stage');
  const videoCanvas = $('video-canvas');
  const videoCtx = videoCanvas.getContext('2d', { alpha: false });
  const stageMsg = $('stage-msg');
  const kbdPill = $('kbd-pill');
  const decPill = $('dec-pill');
  const ledNum = $('led-num');
  const ledCaps = $('led-caps');
  const ledScroll = $('led-scroll');
  const btnRelMouse = $('btn-rel-mouse');
  const btnToggleStream = $('btn-toggle-stream');

  function drawFrame(source, w, h) {
    if (videoCanvas.width !== w || videoCanvas.height !== h) {
      videoCanvas.width = w;
      videoCanvas.height = h;
    }
    videoCtx.drawImage(source, 0, 0);
  }

  store.subscribe('video', v => {
    stageMsg.hidden = !v.stageMsg;
    stageMsg.textContent = v.stageMsg || '';
    setPill(decPill, v.decText, v.decTone);
    btnToggleStream.textContent = v.paused ? 'Resume' : 'Pause';
  });

  store.subscribe('ws', s => {
    if (!s.focused) {
      setPill(kbdPill, 'Keys: click viewport to capture', '');
    } else {
      setPill(kbdPill, `Keys: active (mod 0x${s.kbdMod.toString(16)}, ${s.kbdHeld} held, ${s.txCount} tx)`, 'ok');
    }
    setPill(ledNum, 'NUM', (s.leds & 1) ? 'ok' : '');
    setPill(ledCaps, 'CAPS', (s.leds & 2) ? 'ok' : '');
    setPill(ledScroll, 'SCRL', (s.leds & 4) ? 'ok' : '');
    btnRelMouse.classList.toggle('active', s.pointerLocked);
  });

  function sendMouse(ev, wheel, pan) {
    if (document.pointerLockElement === stage) {
      controlTransport.sendMouseRel(ev.buttons, ev.movementX || 0, ev.movementY || 0, wheel, pan);
    } else {
      const rect = videoCanvas.getBoundingClientRect();
      const rx = ev.clientX - rect.left;
      const ry = ev.clientY - rect.top;
      controlTransport.sendMouseAbs(ev.buttons, rx, ry, rect.width, rect.height, wheel, pan);
    }
  }

  stage.addEventListener('pointerdown', ev => {
    stage.focus();
    ev.preventDefault();
    sendMouse(ev, 0, 0);
  });
  stage.addEventListener('pointerup', ev => {
    ev.preventDefault();
    sendMouse(ev, 0, 0);
  });
  stage.addEventListener('pointermove', ev => {
    if (document.pointerLockElement === stage || document.activeElement === stage || ev.buttons) {
      sendMouse(ev, 0, 0);
    }
  });
  stage.addEventListener('wheel', ev => {
    ev.preventDefault();
    const w = ev.deltaY === 0 ? 0 : (ev.deltaY < 0 ? 1 : -1);
    const p = ev.deltaX === 0 ? 0 : (ev.deltaX < 0 ? 1 : -1);
    sendMouse(ev, w, p);
  }, { passive: false });
  stage.addEventListener('contextmenu', ev => ev.preventDefault());
  stage.addEventListener('focus', () => store.update('ws', { focused: true }));
  stage.addEventListener('blur', () => {
    controlTransport.sendReleaseAll();
    store.update('ws', { focused: false });
  });

  function handleWindowKey(ev, pressed) {
    if (document.activeElement !== stage) return;
    if (controlTransport.handleHidKey(ev.code || '', pressed)) {
      ev.preventDefault();
      ev.stopPropagation();
    }
  }

  window.addEventListener('keydown', ev => handleWindowKey(ev, true));
  window.addEventListener('keyup', ev => handleWindowKey(ev, false));
  window.addEventListener('blur', () => controlTransport.sendReleaseAll());
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) videoTransport.onDocumentVisible();
  });
  document.addEventListener('pointerlockchange', () => {
    store.update('ws', { pointerLocked: document.pointerLockElement === stage });
  });

  $('btn-takeover').addEventListener('click', () => controlTransport.sendTakeover());
  $('btn-cad').addEventListener('click', () => controlTransport.sendParsedChord('ctrl+alt+del'));
  $('btn-release').addEventListener('click', () => controlTransport.sendReleaseAll());
  btnRelMouse.addEventListener('click', () => {
    if (document.pointerLockElement === stage) document.exitPointerLock?.();
    else stage.requestPointerLock?.();
  });
  btnToggleStream.addEventListener('click', () => {
    videoTransport.setPaused(!store.get('video').paused);
  });
  $('btn-keyframe').addEventListener('click', () => videoTransport.forceKeyframe());
  $('btn-fullscreen').addEventListener('click', () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else stage.requestFullscreen?.();
  });

  $('btn-bar-wol').addEventListener('click', () => onAction('/api/v1/power/wake'));
  $('btn-bar-usbwake').addEventListener('click', () => onAction('/api/v1/power/usb'));
  $('btn-bar-hdmi').addEventListener('click', () => onAction('/api/v1/video/reconnect'));

  return { drawFrame };
}

// --- Region: Control tab (Paste, Chords, Wake/USB/HDMI) ---
function createControlView({ store, getBridge, controlTransport, onAction }) {
  const pasteInput = $('paste-input');
  const pastePill = $('paste-pill');
  const chordInput = $('chord-input');
  const chordPill = $('chord-pill');
  const actionNote = $('action-note');

  store.subscribe('ui', u => {
    setNote(actionNote, u.actionNoteText, u.actionNoteTone);
  });

  function validatePaste() {
    const bridge = getBridge();
    if (!bridge) return true;
    const text = pasteInput.value;
    if (!text) {
      setPill(pastePill, 'Ready', '');
      return true;
    }
    const bad = bridge.validate.pasteAsciiBadCount(text);
    if (bad > 0) {
      setPill(pastePill, `${bad} non-US-ASCII char(s)`, 'warn');
      return false;
    }
    setPill(pastePill, `${text.length} chars OK`, 'ok');
    return true;
  }

  function validateChord() {
    const bridge = getBridge();
    if (!bridge) return false;
    const s = chordInput.value.trim();
    const res = bridge.validate.parseChord(s);
    if (res.rc === 0) {
      setPill(chordPill, `mod 0x${res.mod.toString(16)} usage 0x${res.code.toString(16)}`, 'ok');
      return true;
    }
    const label = res.rc === 2 ? 'Multi-key invalid' : res.rc === 3 ? 'Unknown key' : 'Invalid chord';
    setPill(chordPill, label, 'bad');
    return false;
  }

  pasteInput.addEventListener('input', validatePaste);
  $('btn-paste-clear').addEventListener('click', () => {
    pasteInput.value = '';
    validatePaste();
  });
  $('btn-paste-send').addEventListener('click', () => {
    const text = pasteInput.value;
    if (text) onAction('/api/v1/hid/type', { text });
  });

  chordInput.addEventListener('input', validateChord);
  $('btn-chord-send').addEventListener('click', () => {
    const s = chordInput.value.trim();
    if (controlTransport.sendParsedChord(s)) {
      store.update('ui', { actionNoteText: `Sent chord "${s}" over /ws (Blood WASM).`, actionNoteTone: 'ok' });
    } else {
      store.update('ui', { actionNoteText: `Invalid chord "${s}".`, actionNoteTone: 'bad' });
    }
  });

  document.querySelectorAll('[data-quick-chord]').forEach(btn => {
    btn.addEventListener('click', () => {
      const c = btn.dataset.quickChord;
      if (controlTransport.sendParsedChord(c)) {
        store.update('ui', { actionNoteText: `Sent chord "${c}" over /ws.`, actionNoteTone: 'ok' });
      }
    });
  });

  $('btn-wol').addEventListener('click', () => onAction('/api/v1/power/wake'));
  $('btn-usb-wake').addEventListener('click', () => onAction('/api/v1/power/usb'));
  $('btn-usb-reattach').addEventListener('click', () => onAction('/api/v1/hid/reattach'));
  $('btn-hdmi-reconnect').addEventListener('click', () => onAction('/api/v1/video/reconnect'));

  return { validatePaste, validateChord };
}

// --- Region: Serial VT500/xterm console ---
function createSerialView({ store, api, getBridge, serialTransport }) {
  const serPill = $('ser-pill');
  const serVtPill = $('ser-vt-pill');
  const serSize = $('ser-size');
  const serMeta = $('ser-meta');
  const serTerm = $('ser-term');
  const serInput = $('ser-input');
  const btnConnect = $('btn-ser-connect');

  let renderQueued = false;

  store.subscribe('serial', s => {
    setPill(serPill, s.statusText, s.statusTone);
    btnConnect.textContent = s.connected ? 'Disconnect' : 'Connect';
    setNote(serMeta, s.metaText, s.metaTone);
  });

  function parseSelectedSize() {
    const [r, c] = (serSize.value || '24x80').split('x').map(Number);
    return [r || 24, c || 80];
  }

  function renderNow() {
    renderQueued = false;
    const bridge = getBridge();
    if (!bridge || !bridge.vt.isReady()) return;
    const atBottom = (serTerm.scrollHeight - serTerm.scrollTop - serTerm.clientHeight) < 32;
    // Sanitized HTML generated by Blood pkg/vt (HTML entities + inline SGR styles only).
    serTerm.innerHTML = bridge.vt.renderHtml(300);
    if (atBottom) serTerm.scrollTop = serTerm.scrollHeight;
    const meta = bridge.vt.meta();
    if (meta) {
      const altTag = meta.alt ? ' | ALT' : '';
      setPill(serVtPill, `VT ${meta.cols}x${meta.rows} | ${meta.curRow + 1},${meta.curCol + 1}${altTag}`, meta.alt ? 'warn' : 'ok');
    }
  }

  function scheduleRender() {
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(renderNow);
  }

  async function refreshSerialStatus() {
    try {
      const st = await api.getJson('/api/v1/serial');
      if (st._auth) return;
      const bridge = getBridge();
      const rxFmt = bridge ? bridge.format.bytes(st.rxBytes || 0) : `${st.rxBytes || 0} B`;
      const txFmt = bridge ? bridge.format.bytes(st.txBytes || 0) : `${st.txBytes || 0} B`;
      const mode = st.usb
        ? 'USB CDC-ACM (/dev/ttyACM0)'
        : `UART (TX=${st.tx}, RX=${st.rx}, ${st.baud} baud)`;
      store.update('serial', {
        metaText: `${st.running ? 'Running' : 'Stopped'} | ${mode} | RX ${rxFmt} / TX ${txFmt} | Click terminal to type interactively`,
        metaTone: st.running ? 'ok' : 'warn',
      });
    } catch (err) {
      store.update('serial', {
        metaText: 'Serial status unavailable: ' + err.message,
        metaTone: 'warn',
      });
    }
  }

  btnConnect.addEventListener('click', () => {
    const bridge = getBridge();
    if (bridge && !bridge.vt.isReady()) {
      const [rows, cols] = parseSelectedSize();
      bridge.vt.ensureInit(rows, cols);
      renderNow();
    }
    serialTransport.toggle();
  });

  $('btn-ser-clear').addEventListener('click', () => {
    const bridge = getBridge();
    if (!bridge) return;
    const [rows, cols] = parseSelectedSize();
    if (bridge.vt.ensureInit(rows, cols)) {
      bridge.vt.clearScrollback();
      bridge.vt.feed('\x1b[2J\x1b[H');
      renderNow();
    }
  });

  $('btn-ser-reset').addEventListener('click', () => {
    const bridge = getBridge();
    if (!bridge) return;
    const [rows, cols] = parseSelectedSize();
    if (bridge.vt.ensureInit(rows, cols)) {
      bridge.vt.reset();
      renderNow();
    }
  });

  serSize.addEventListener('change', () => {
    const bridge = getBridge();
    if (!bridge) return;
    const [rows, cols] = parseSelectedSize();
    bridge.vt.resize(rows, cols);
    renderNow();
  });

  serTerm.addEventListener('keydown', ev => {
    if (ev.key === 'Shift' || ev.key === 'Control' || ev.key === 'Alt' || ev.key === 'Meta' || ev.key === 'CapsLock') return;
    if ((ev.ctrlKey && ev.shiftKey && (ev.key === 'C' || ev.key === 'V')) || (ev.metaKey && (ev.key === 'c' || ev.key === 'v'))) return;
    const bridge = getBridge();
    if (!bridge) return;
    const mods = (ev.shiftKey ? 1 : 0) | (ev.altKey ? 2 : 0) | (ev.ctrlKey ? 4 : 0) | (ev.metaKey ? 8 : 0);
    const seq = bridge.vt.encodeDomKey(ev.key, mods);
    if (seq) {
      ev.preventDefault();
      serialTransport.sendBytes(seq);
    }
  });

  serTerm.addEventListener('paste', ev => {
    const text = ev.clipboardData && ev.clipboardData.getData('text');
    const bridge = getBridge();
    if (!text || !bridge) return;
    ev.preventDefault();
    const seq = bridge.vt.encodePaste(text);
    if (seq) serialTransport.sendBytes(seq);
  });

  const sendLine = () => {
    serialTransport.sendText(serInput.value + '\r');
    serInput.value = '';
  };
  $('btn-ser-send').addEventListener('click', sendLine);
  serInput.addEventListener('keydown', ev => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      sendLine();
    }
  });

  $('btn-ser-ctrlc').addEventListener('click', () => serialTransport.sendBytes(new Uint8Array([0x03])));
  $('btn-ser-ctrld').addEventListener('click', () => serialTransport.sendBytes(new Uint8Array([0x04])));
  $('btn-ser-ctrlz').addEventListener('click', () => serialTransport.sendBytes(new Uint8Array([0x1a])));
  $('btn-ser-esc').addEventListener('click', () => serialTransport.sendBytes(new Uint8Array([0x1b])));
  $('btn-ser-nl').addEventListener('click', () => serialTransport.sendBytes(new Uint8Array([0x0d])));

  return { renderNow, scheduleRender, refreshSerialStatus, parseSelectedSize };
}

// --- Region: USB DWC2 budget planner & Network Virtual Media ---
function createUsbMediaView({ store, api, getBridge, mediaTransport }) {
  const fnGrid = $('fn-grid');
  const inTxt = $('in-txt');
  const inBar = $('in-bar');
  const fifoTxt = $('fifo-txt');
  const fifoBar = $('fifo-bar');
  const trimNote = $('trim-note');
  const btnHs = $('btn-hs');
  const btnFs = $('btn-fs');
  const bmediaPill = $('bmedia-pill');
  const bmediaFile = $('bmedia-file');
  const bmediaCdrom = $('bmedia-cdrom');
  const btnServe = $('btn-bmedia-serve');
  const btnStop = $('btn-bmedia-stop');
  const mediaNote = $('media-note');
  const mediaUrlInput = $('media-url-input');

  function renderPlanner() {
    const bridge = getBridge();
    if (!bridge) return;
    const u = store.get('usb');
    const hs = u.highSpeed;
    const mask = u.mask;

    const inUsed = bridge.usb.inUsed(mask, hs);
    const inMax = bridge.usb.inMax();
    const fifoBytes = bridge.usb.fifoBytes(mask, hs);
    const fifoMax = bridge.usb.fifoMaxBytes();
    const fits = bridge.usb.fits(mask, hs);
    const kept = bridge.usb.trimKept(mask, hs);
    const dropped = bridge.usb.trimDropped(mask, hs);

    btnHs.classList.toggle('active', hs);
    btnFs.classList.toggle('active', !hs);

    const fnCount = bridge.usb.fnCount();
    fnGrid.textContent = '';
    for (let i = 0; i < fnCount; i++) {
      const bit = 1 << i;
      const on = (mask & bit) !== 0;
      const isDropped = (dropped & bit) !== 0;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'fn-btn' + (on ? ' active' : '') + (isDropped ? ' dropped' : '');
      const title = document.createElement('span');
      title.textContent = bridge.usb.fnLabel(i) || ('Fn ' + i);
      const sub = document.createElement('span');
      sub.className = 'sub';
      sub.textContent = `${bridge.usb.fnInEps(i)} IN / ${bridge.usb.fnOutEps(i)} OUT` + (isDropped ? ' (trimmed)' : '');
      btn.append(title, sub);
      btn.addEventListener('click', () => {
        const nextMask = bridge.usb.toggleFn(store.get('usb').mask, i);
        store.update('usb', { mask: nextMask });
      });
      fnGrid.append(btn);
    }

    const inPct = bridge.usb.pctOf(inUsed, inMax);
    const fifoPct = bridge.usb.pctOf(fifoBytes, fifoMax);
    inTxt.textContent = `${inUsed} / ${inMax} (${inPct}%)`;
    fifoTxt.textContent = `${fifoBytes} / ${fifoMax} B (${fifoPct}%)`;
    inBar.style.width = Math.min(100, inPct) + '%';
    inBar.className = inUsed > inMax ? 'bad' : inPct >= 85 ? 'warn' : '';
    fifoBar.style.width = Math.min(100, fifoPct) + '%';
    fifoBar.className = fifoBytes > fifoMax ? 'bad' : fifoPct >= 85 ? 'warn' : '';

    if (fits) {
      setNote(trimNote, `Fits DWC2 budget (mask 0x${mask.toString(16)}). No functions trimmed.`, 'ok');
    } else {
      const effIn = bridge.usb.inUsed(kept, hs);
      const effFifo = bridge.usb.fifoBytes(kept, hs);
      const droppedNames = bridge.usb.formatMaskNames(dropped);
      setNote(
        trimNote,
        `Over budget - firmware trims: ${droppedNames}. Effective mask 0x${kept.toString(16)} (${effIn}/${inMax} IN, ${effFifo}/${fifoMax} B).`,
        'bad'
      );
    }
  }

  function verifyFirmwareParity() {
    const bridge = getBridge();
    const fwSets = store.get('usb').fwSets;
    if (!bridge || !Array.isArray(fwSets)) return;
    let mismatches = 0;
    for (let m = 0; m < fwSets.length; m++) {
      const [fwIn, fwBytes] = fwSets[m];
      if (bridge.usb.inUsed(m, true) !== fwIn || bridge.usb.fifoBytes(m, true) !== fwBytes) {
        mismatches++;
      }
    }
    store.update('usb', {
      parityText: mismatches === 0 ? `Parity: ${fwSets.length}/${fwSets.length} exact` : `Parity: ${mismatches} mismatches`,
      parityTone: mismatches === 0 ? 'ok' : 'bad',
    });
  }

  store.subscribe('usb', () => renderPlanner());

  store.subscribe('media', m => {
    setPill(bmediaPill, m.pillText, m.pillTone);
    setNote(mediaNote, m.noteText, m.noteTone);
    const busy = m.active || m.connecting;
    btnServe.disabled = busy;
    btnStop.disabled = !busy;
  });

  async function refreshUsb() {
    try {
      const data = await api.getJson('/api/v1/usb');
      if (data._auth) {
        store.update('usb', { parityText: 'Sign in required', parityTone: 'warn' });
        return;
      }
      const patch = { fwSets: data.sets || null };
      if (typeof data.on === 'number') {
        patch.liveMask = data.on >>> 0;
        patch.mask = data.on >>> 0;
      }
      store.update('usb', patch);
      verifyFirmwareParity();
    } catch (_) {
      store.update('usb', { parityText: 'USB API offline', parityTone: 'warn' });
    }
  }

  function redactUrl(url) {
    const bridge = getBridge();
    return bridge ? bridge.validate.redactMediaUrl(url) : (url || '');
  }

  async function refreshMedia() {
    try {
      const data = await api.getJson('/api/v1/storage/images');
      if (data._auth) {
        store.update('media', { noteText: 'Sign in first.', noteTone: 'warn' });
        return;
      }
      const active = data.active || '';
      const urlInfo = data.url || {};
      const brInfo = data.browser || {};
      const parts = [active ? `Active: ${active}` : 'Drive: empty'];
      if (urlInfo.url) parts.push(`URL (${urlInfo.state || '?'}): ${redactUrl(urlInfo.url)}`);
      if (brInfo.state && brInfo.state !== 'off') parts.push(`Browser (${brInfo.state}): ${brInfo.name || '?'}`);
      store.update('media', { noteText: parts.join(' | '), noteTone: active ? 'ok' : '' });
    } catch (err) {
      store.update('media', { noteText: 'Storage API unavailable: ' + err.message, noteTone: 'warn' });
    }
  }

  async function selectMedia(patch, label) {
    // Stop active browser media when switching to @url or ejecting.
    if (mediaTransport.isActive()) {
      mediaTransport.stop({ notifyServer: true, clearToken: true, refresh: false });
    }
    try {
      await api.putJson('/api/v1/settings', patch);
      store.update('media', { noteText: `Updated virtual media: ${label}`, noteTone: 'ok' });
      refreshMedia();
    } catch (err) {
      store.update('media', { noteText: `Media change failed: ${err.message}`, noteTone: 'bad' });
    }
  }

  btnHs.addEventListener('click', () => store.update('usb', { highSpeed: true }));
  btnFs.addEventListener('click', () => store.update('usb', { highSpeed: false }));
  $('btn-preset-live').addEventListener('click', () => {
    const lm = store.get('usb').liveMask;
    if (lm !== null) store.update('usb', { mask: lm });
  });
  $('btn-preset-hid').addEventListener('click', () => store.update('usb', { mask: 3 }));
  $('btn-preset-all').addEventListener('click', () => store.update('usb', { mask: 0x1ff }));

  $('btn-media-refresh').addEventListener('click', refreshMedia);
  $('btn-media-eject').addEventListener('click', () => selectMedia({ msc_image: '', msc_url: '' }, 'ejected'));
  $('btn-media-url').addEventListener('click', () => {
    const u = mediaUrlInput.value.trim();
    if (!u) return;
    selectMedia({ msc_url: u, msc_image: '@url' }, redactUrl(u));
  });
  btnServe.addEventListener('click', () => {
    const file = bmediaFile.files && bmediaFile.files[0];
    mediaTransport.start(file, bmediaCdrom.checked);
  });
  btnStop.addEventListener('click', () => mediaTransport.stop());

  return { renderPlanner, verifyFirmwareParity, refreshUsb, refreshMedia };
}

// --- Region: Automation (Runbooks, Schedules, Notify, MQTT, Cron) ---
function createAutomationView({ api, getBridge, onAction }) {
  const notifyPill = $('notify-pill');
  const hookPill = $('hook-pill');
  const ntfyPill = $('ntfy-pill');
  const mqttPill = $('mqtt-pill');
  const notifyNote = $('notify-note');
  const rbSelect = $('rb-select');
  const scSelect = $('sc-select');
  const autoStatus = $('auto-status');
  const cronInput = $('cron-input');
  const cronPill = $('cron-pill');
  const cronNote = $('cron-note');
  const rbInput = $('rb-input');
  const rbLangPill = $('rb-lang-pill');

  function validateCron() {
    const bridge = getBridge();
    if (!bridge) return;
    const { rc, msg } = bridge.validate.cronValidate(cronInput.value);
    if (rc === 0) {
      setPill(cronPill, 'Valid', 'ok');
      setNote(cronNote, msg, 'ok');
    } else {
      setPill(cronPill, 'Invalid', 'bad');
      setNote(cronNote, msg, 'bad');
    }
  }

  function inspectRunbook() {
    const bridge = getBridge();
    if (!bridge) return;
    const ducky = bridge.validate.isDucky(rbInput.value);
    setPill(rbLangPill, ducky ? 'DuckyScript detected' : 'Native runbook', ducky ? 'ok' : '');
  }

  function fillSelect(sel, rawJson, emptyLabel) {
    sel.textContent = '';
    let arr = [];
    try { arr = JSON.parse(rawJson || '[]'); } catch (_) {}
    if (!Array.isArray(arr) || !arr.length) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = emptyLabel;
      sel.append(opt);
      return;
    }
    for (const item of arr) {
      if (!item || !item.name) continue;
      const opt = document.createElement('option');
      opt.value = item.name;
      opt.textContent = item.name;
      sel.append(opt);
    }
  }

  async function refreshAutomation() {
    try {
      const [rb, sc, nt, sys, vals] = await Promise.all([
        api.getJson('/api/v1/runbooks/status'),
        api.getJson('/api/v1/schedules/status'),
        api.getJson('/api/v1/notify/status'),
        api.getJson('/api/v1/system/info'),
        api.getJson('/api/v1/settings').catch(() => ({})),
      ]);
      if (nt && !nt._auth) {
        const ready = nt.ready || {};
        setPill(notifyPill, nt.enabled ? 'Notify: ON' : 'Notify: Off', nt.enabled ? 'ok' : '');
        setPill(hookPill, ready.notify_hook_ev ? 'Webhook: Ready' : 'Webhook: Unset', ready.notify_hook_ev ? 'ok' : '');
        setPill(ntfyPill, ready.notify_ntfy_ev ? 'ntfy: Ready' : 'ntfy: Unset', ready.notify_ntfy_ev ? 'ok' : '');
        setNote(
          notifyNote,
          `Last result: ${nt.lastResult || '--'}${nt.lastAt ? ' @ ' + nt.lastAt : ''} (pending: ${nt.pending || 0})`,
          nt.lastResult === 'ok' ? 'ok' : ''
        );
      }
      if (sys && sys.mqtt) {
        setPill(
          mqttPill,
          sys.mqtt.connected ? 'MQTT: Connected' : sys.mqtt.enabled ? 'MQTT: Connecting' : 'MQTT: Off',
          sys.mqtt.connected ? 'ok' : sys.mqtt.enabled ? 'warn' : ''
        );
      }
      fillSelect(rbSelect, vals && vals.runbooks_json, '(no saved runbooks)');
      fillSelect(scSelect, vals && vals.schedules_json, '(no saved schedules)');
      autoStatus.textContent = JSON.stringify({ runbooks: rb, schedules: sc }, null, 2);
    } catch (err) {
      autoStatus.textContent = 'Automation status error: ' + err.message;
    }
  }

  async function testNotify(channel) {
    try {
      await api.postJson('/api/v1/notify/test', channel ? { channel } : {});
      setNote(notifyNote, `Queued test notification (${channel || 'all channels'}).`, 'ok');
      setTimeout(refreshAutomation, 2500);
    } catch (err) {
      setNote(notifyNote, err.message, 'bad');
    }
  }

  cronInput.addEventListener('input', validateCron);
  rbInput.addEventListener('input', inspectRunbook);
  $('btn-auto-refresh').addEventListener('click', refreshAutomation);
  $('btn-rb-stop').addEventListener('click', () => onAction('/api/v1/runbooks/stop'));
  $('btn-rb-run').addEventListener('click', async () => {
    const name = rbSelect.value;
    if (name) {
      await onAction('/api/v1/runbooks/run', { name });
      refreshAutomation();
    }
  });
  $('btn-sc-run').addEventListener('click', async () => {
    const name = scSelect.value;
    if (name) {
      await onAction('/api/v1/schedules/run', { name });
      refreshAutomation();
    }
  });
  $('btn-notify-test-all').addEventListener('click', () => testNotify(''));
  $('btn-notify-test-hook').addEventListener('click', () => testNotify('notify_hook_ev'));
  $('btn-notify-test-ntfy').addEventListener('click', () => testNotify('notify_ntfy_ev'));

  return { refreshAutomation, validateCron, inspectRunbook };
}

// --- Region: Security, 2FA, OIDC & MCP Tokens ---
function createSecurityView({ api, modal, refreshAuthSession }) {
  const mcpTokPill = $('mcp-tok-pill');
  const mcpScopeInput = $('mcp-scope-input');
  const mcpScopePower = $('mcp-scope-power');
  const mcpTokNote = $('mcp-tok-note');
  const viewTokPill = $('view-tok-pill');
  const vtokNote = $('vtok-note');
  const tfaPill = $('tfa-pill');
  const tfaEnrollBox = $('tfa-enroll-box');
  const tfaQr = $('tfa-qr');
  const tfaSecretTxt = $('tfa-secret-txt');
  const tfaPass = $('tfa-pass');
  const tfaCode = $('tfa-code');
  const tfaNote = $('tfa-note');
  const oidcClockPill = $('oidc-clock-pill');
  const oidcJson = $('oidc-json');
  const oidcPass = $('oidc-pass');
  const oidcNote = $('oidc-note');
  const pwCur = $('pw-cur');
  const pwNext = $('pw-next');
  const tlsPill = $('tls-pill');
  const secNote = $('sec-note');

  function drawQrMatrix(canvas, size, bits) {
    const scale = Math.max(2, Math.floor(156 / (size + 4)));
    const dim = (size + 4) * scale;
    canvas.width = dim;
    canvas.height = dim;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#fff';
    ctx.fillRect(0, 0, dim, dim);
    ctx.fillStyle = '#000';
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (bits[y * size + x] === '1') {
          ctx.fillRect((x + 2) * scale, (y + 2) * scale, scale, scale);
        }
      }
    }
  }

  async function refreshSecurity() {
    try {
      const [sess, atok, tls, oidc] = await Promise.all([
        api.getJson('/api/v1/auth/session'),
        api.getJson('/api/v1/auth/agent-token').catch(() => null),
        api.getJson('/api/v1/tls').catch(() => null),
        api.getJson('/api/v1/auth/oidc').catch(() => null),
      ]);
      if (sess && !sess._auth) {
        setPill(tfaPill, sess.twoFactor ? '2FA: Enabled' : '2FA: Off', sess.twoFactor ? 'ok' : '');
        setPill(viewTokPill, sess.viewToken ? 'View Token: Active' : 'View Token: None', sess.viewToken ? 'ok' : '');
      }
      if (atok && !atok._auth) {
        const scopes = ['read', atok.input ? 'input' : null, atok.power ? 'power' : null].filter(Boolean).join('+');
        setPill(mcpTokPill, atok.exists ? `Active (${scopes})` : 'None', atok.exists ? 'ok' : '');
      }
      if (tls && !tls._auth) {
        setPill(
          tlsPill,
          tls.https ? (tls.custom ? 'HTTPS (custom cert)' : 'HTTPS (device CA)') : 'Plain HTTP',
          tls.https ? 'ok' : 'warn'
        );
      }
      if (oidc && !oidc._auth) {
        setPill(oidcClockPill, oidc.clockReady ? 'NTP Clock: Ready' : 'NTP Clock: Unsynced', oidc.clockReady ? 'ok' : 'warn');
        oidcJson.value = oidc.config ? JSON.stringify(oidc.config, null, 2) : '';
      }
    } catch (_) {}
  }

  $('btn-sec-refresh').addEventListener('click', refreshSecurity);

  $('btn-mcp-create').addEventListener('click', async () => {
    mcpTokNote.hidden = false;
    try {
      const res = await api.postJson('/api/v1/auth/agent-token', {
        input: mcpScopeInput.checked,
        power: mcpScopePower.checked,
      });
      setNote(mcpTokNote, `New MCP Bearer Token (copy now, shown once): ${res.token}`, 'ok');
      refreshSecurity();
    } catch (err) {
      setNote(mcpTokNote, err.message, 'bad');
    }
  });

  $('btn-mcp-revoke').addEventListener('click', async () => {
    mcpTokNote.hidden = false;
    try {
      await api.delJson('/api/v1/auth/agent-token');
      setNote(mcpTokNote, 'MCP agent token revoked.', 'warn');
      refreshSecurity();
    } catch (err) {
      setNote(mcpTokNote, err.message, 'bad');
    }
  });

  $('btn-vtok-create').addEventListener('click', async () => {
    vtokNote.hidden = false;
    try {
      const res = await api.postJson('/api/v1/auth/token');
      setNote(vtokNote, `Viewing token (shown once): ${res.token}`, 'ok');
      refreshSecurity();
    } catch (err) {
      setNote(vtokNote, err.message, 'bad');
    }
  });

  $('btn-vtok-revoke').addEventListener('click', async () => {
    vtokNote.hidden = false;
    try {
      await api.delJson('/api/v1/auth/token');
      setNote(vtokNote, 'Viewing token revoked.', 'warn');
      refreshSecurity();
    } catch (err) {
      setNote(vtokNote, err.message, 'bad');
    }
  });

  $('btn-tfa-begin').addEventListener('click', async () => {
    tfaNote.hidden = false;
    try {
      const res = await api.postJson('/api/v1/auth/2fa/begin');
      tfaEnrollBox.hidden = false;
      tfaSecretTxt.textContent = `Secret: ${res.secret}`;
      if (res.qr && res.qrSize) drawQrMatrix(tfaQr, res.qrSize, res.qr);
      setNote(tfaNote, 'Scan QR code and enter the 6-digit code + your password to enable 2FA.', 'ok');
    } catch (err) {
      setNote(tfaNote, err.message, 'bad');
    }
  });

  $('btn-tfa-enable').addEventListener('click', async () => {
    tfaNote.hidden = false;
    try {
      const res = await api.postJson('/api/v1/auth/2fa/enable', {
        password: tfaPass.value,
        code: tfaCode.value.trim(),
        now: Math.floor(Date.now() / 1000),
      });
      tfaPass.value = '';
      tfaCode.value = '';
      tfaEnrollBox.hidden = true;
      setNote(tfaNote, `2FA enabled! Save recovery codes: ${(res.recovery || []).join(', ')}`, 'ok');
      refreshSecurity();
    } catch (err) {
      setNote(tfaNote, err.message, 'bad');
    }
  });

  $('btn-tfa-disable').addEventListener('click', async () => {
    const vals = await modal.prompt({
      title: 'Disable Two-Factor Auth',
      message: 'Confirm your current owner password and active 2FA (or recovery) code.',
      okLabel: 'Disable 2FA',
      danger: true,
      fields: [
        { name: 'password', label: 'Current Owner Password', type: 'password', required: true, autocomplete: 'current-password' },
        { name: 'code', label: '2FA / Recovery Code', type: 'text', placeholder: '6-digit code or XXXX-XXXX', required: true, trim: true, autocomplete: 'one-time-code' },
      ],
    });
    if (!vals) return;
    tfaNote.hidden = false;
    try {
      await api.postJson('/api/v1/auth/2fa/disable', {
        password: vals.password,
        code: vals.code,
        now: Math.floor(Date.now() / 1000),
      });
      setNote(tfaNote, '2FA disabled.', 'warn');
      refreshSecurity();
    } catch (err) {
      setNote(tfaNote, err.message, 'bad');
    }
  });

  $('btn-oidc-save').addEventListener('click', async () => {
    oidcNote.hidden = false;
    try {
      const cfg = JSON.parse(oidcJson.value);
      await api.putJson('/api/v1/auth/oidc', { config: cfg, current: oidcPass.value });
      oidcPass.value = '';
      setNote(oidcNote, 'OIDC config saved.', 'ok');
      refreshSecurity();
      refreshAuthSession();
    } catch (err) {
      setNote(oidcNote, err.message, 'bad');
    }
  });

  $('btn-oidc-clear').addEventListener('click', async () => {
    oidcNote.hidden = false;
    try {
      await api.putJson('/api/v1/auth/oidc', { config: null, current: oidcPass.value });
      oidcPass.value = '';
      oidcJson.value = '';
      setNote(oidcNote, 'OIDC config cleared.', 'warn');
      refreshSecurity();
      refreshAuthSession();
    } catch (err) {
      setNote(oidcNote, err.message, 'bad');
    }
  });

  $('btn-pw-save').addEventListener('click', async () => {
    secNote.hidden = false;
    try {
      await api.postJson('/api/v1/auth/password', { current: pwCur.value, next: pwNext.value });
      pwCur.value = '';
      pwNext.value = '';
      setNote(secNote, 'Password changed. Please sign in again.', 'ok');
      refreshAuthSession();
    } catch (err) {
      setNote(secNote, err.message, 'bad');
    }
  });

  return { refreshSecurity };
}

// --- Region: Profiles & Schema-Driven Settings ---
function createSettingsView({ store, api, getBridge, onAction, onSettingsSaved }) {
  const profSelect = $('prof-select');
  const setDirtyPill = $('set-dirty-pill');
  const btnSetSave = $('btn-set-save');
  const setSearch = $('set-search');
  const setSections = $('set-sections');
  const pinConflictNote = $('pin-conflict-note');
  const setNoteEl = $('set-note');
  const setList = $('set-list');

  let schema = null;
  let values = {};
  let dirty = {};
  let activeSection = 'all';
  let cachedPins = null;
  let schemaByKey = new Map();
  let rowMap = new Map();

  function getEffectiveValue(key) {
    if (Object.prototype.hasOwnProperty.call(dirty, key)) return dirty[key];
    return values[key];
  }

  function valuesEqual(def, nextVal, baseVal) {
    if (def && def.secret) {
      return String(nextVal == null ? '' : nextVal) === '';
    }
    if (def && def.type === 'bool') {
      return Boolean(nextVal) === Boolean(baseVal);
    }
    if (def && (def.type === 'int' || def.type === 'enum')) {
      return Number(nextVal) === Number(baseVal);
    }
    return String(nextVal == null ? '' : nextVal) === String(baseVal == null ? '' : baseVal);
  }

  function updateDirtyBadge() {
    const n = Object.keys(dirty).length;
    setPill(setDirtyPill, `${n} unsaved`, n > 0 ? 'warn' : '');
    btnSetSave.disabled = n === 0;
  }

  function checkPinConflict() {
    const bridge = getBridge();
    if (!bridge || !schema || !Array.isArray(schema.settings)) {
      pinConflictNote.hidden = true;
      return;
    }
    const pinDefs = schema.settings.filter(s =>
      s.pin || (s.key && (s.key.endsWith('_gpio') || s.key.endsWith('_pin') || s.key.endsWith('_sda') || s.key.endsWith('_scl')))
    );
    if (!pinDefs.length) {
      pinConflictNote.hidden = true;
      return;
    }
    const fixedSet = new Set();
    if (cachedPins && Array.isArray(cachedPins.reserved)) {
      for (const f of cachedPins.reserved) {
        if (typeof f.pin === 'number' && f.pin >= 0) fixedSet.add(f.pin);
      }
    }
    const entries = pinDefs.slice(0, 48).map(def => {
      const isDirty = Object.prototype.hasOwnProperty.call(dirty, def.key);
      const num = Number(isDirty ? dirty[def.key] : values[def.key]);
      const gpio = Number.isFinite(num) ? num : -1;
      return {
        key: def.key,
        gpio,
        dirty: isDirty,
        fixed: gpio >= 0 && fixedSet.has(gpio),
      };
    });
    const res = bridge.settings.pinConflict(entries);
    if (res.kind === 1 && res.mineIdx >= 0 && res.mineIdx < entries.length) {
      pinConflictNote.hidden = false;
      setNote(pinConflictNote, `Pin conflict (Blood WASM): ${entries[res.mineIdx].key} uses a fixed board peripheral GPIO.`, 'bad');
    } else if (res.kind === 2 && res.mineIdx >= 0 && res.mineIdx < entries.length && res.theirsIdx >= 0 && res.theirsIdx < entries.length) {
      pinConflictNote.hidden = false;
      setNote(pinConflictNote, `Pin conflict (Blood WASM): ${entries[res.mineIdx].key} clashes with ${entries[res.theirsIdx].key}.`, 'bad');
    } else {
      pinConflictNote.hidden = true;
    }
  }

  function validateSetting(def, val) {
    const bridge = getBridge();
    if (!bridge || !def) return null;

    if (def.type === 'int' && !def.mask) {
      const n = Number(val);
      if (!Number.isFinite(n) || !Number.isInteger(n)) {
        return { ok: false, msg: 'Blood WASM: must be a whole integer' };
      }
      if (def.min != null && def.max != null) {
        const ok = bridge.settings.intInRange(n, false, def.min, def.max);
        if (!ok) {
          return { ok: false, msg: `Blood WASM: value must be between ${def.min} and ${def.max}` };
        }
      }
    }

    if (def.key === 'usb_net' || def.key === 'usb_legacy' || def.key === 'usb_pad') {
      const netNow = Number(getEffectiveValue('usb_net')) !== 0;
      const netWas = Number(values.usb_net) !== 0;
      const sysInfo = store.get('system').info;
      const onTrial = Boolean(sysInfo && (sysInfo.trialSeconds || 0) > 0);
      const auth = store.get('auth');
      const authFlags = (netNow ? KVM_PROTO.CFG_AUTH_NET : 0)
        | (onTrial ? KVM_PROTO.CFG_AUTH_TRIAL : 0)
        | (auth.required ? KVM_PROTO.CFG_AUTH_LOGIN : 0);
      if (def.key === 'usb_net' && !bridge.settings.usbNetAuthOk(authFlags)) {
        return { ok: false, msg: 'Blood WASM: USB Net requires console login authentication' };
      }
      const netFlags = (netNow ? KVM_PROTO.CFG_NET_RESULT : 0)
        | (netWas ? KVM_PROTO.CFG_NET_WAS : 0)
        | (onTrial ? KVM_PROTO.CFG_NET_TRIAL : 0);
      const legacy = Number(getEffectiveValue('usb_legacy')) || 0;
      const pad = Number(getEffectiveValue('usb_pad')) || 0;
      const verdict = bridge.settings.usbNetVerdict(netFlags, legacy, pad);
      if (verdict === KVM_PROTO.CFG_NET_ERR_DEFAULT_BLOCKS) {
        return { ok: false, msg: 'Blood WASM: USB Net conflicts with legacy/gamepad USB endpoint budget' };
      }
      if (verdict === KVM_PROTO.CFG_NET_ERR_NET_BLOCKS) {
        return { ok: false, msg: 'Blood WASM: cannot enable legacy/gamepad while USB Net is active' };
      }
      if (verdict === KVM_PROTO.CFG_NET_ERR_HELD) {
        return { ok: false, msg: 'Blood WASM: USB Net endpoints are still held until reboot/trial completes' };
      }
    }

    if (typeof val !== 'string' || !val) return null;
    if (def.key === 'oidc_issuer' || def.key === 'oidc_discovery') {
      const olen = bridge.validate.oidcHttpsOriginLen(val);
      const ok = olen > 0;
      return {
        ok,
        msg: ok
          ? `Blood WASM: valid HTTPS origin (${val.slice(0, olen)})`
          : 'Blood WASM: must be a strict https:// origin without credentials',
      };
    }
    if (def.key === 'msc_url') {
      return { ok: true, msg: 'Blood WASM shown URL: ' + bridge.validate.redactMediaUrl(val) };
    }
    if (def.key === 'net_hostname') {
      const ok = bridge.validate.hostnameOk(val);
      return {
        ok,
        msg: ok
          ? 'Blood WASM: valid RFC 1123 mDNS hostname'
          : 'Blood WASM: hostname must use A-Z, 0-9, or - (not at ends)',
      };
    }
    return null;
  }

  function isSettingVisible(def) {
    if (!def || !def.showIf) return true;
    const bridge = getBridge();
    if (!bridge) return true;
    return bridge.settings.evalShowIf(def.showIf, key => {
      const v = getEffectiveValue(key);
      const targetDef = schemaByKey.get(key);
      if (targetDef && targetDef.type === 'enum' && Array.isArray(targetDef.choices) && typeof v === 'string') {
        const idx = targetDef.choices.indexOf(v);
        if (idx >= 0) return idx;
      }
      return v;
    });
  }

  function refreshShowIfVisibility() {
    for (const [key, entry] of rowMap.entries()) {
      const visible = isSettingVisible(entry.def);
      entry.row.hidden = !visible;
      if (key === 'usb_net' || key === 'usb_legacy' || key === 'usb_pad') {
        entry.applyValidation(getEffectiveValue(key));
      }
    }
  }

  function renderSettingsList() {
    setList.textContent = '';
    rowMap = new Map();
    if (!schema || !Array.isArray(schema.settings)) return;
    const q = setSearch.value.trim().toLowerCase();
    const items = schema.settings.filter(s => {
      if (activeSection !== 'all' && s.section !== activeSection) return false;
      if (!q) return true;
      return (s.key || '').toLowerCase().includes(q)
        || (s.title || '').toLowerCase().includes(q)
        || (s.help || '').toLowerCase().includes(q)
        || (s.section || '').toLowerCase().includes(q);
    });
    if (!items.length) {
      const d = document.createElement('div');
      d.className = 'note';
      d.textContent = 'No matching settings.';
      setList.append(d);
      return;
    }

    for (const s of items) {
      const row = document.createElement('div');
      const isDirty = Object.prototype.hasOwnProperty.call(dirty, s.key);
      row.className = 'set-row' + (isDirty ? ' dirty' : '');
      row.dataset.key = s.key;
      const curVal = isDirty ? dirty[s.key] : (s.secret ? '' : values[s.key]);

      const hd = document.createElement('div');
      hd.className = 'set-hd';
      const ttl = document.createElement('span');
      ttl.textContent = s.title || s.key;
      const keySpan = document.createElement('span');
      keySpan.className = 'set-key';
      keySpan.textContent = s.key + (s.reboot ? ' [reboot]' : '');
      hd.append(ttl, keySpan);
      row.append(hd);

      const badge = document.createElement('div');
      badge.className = 'set-help';
      const applyValidation = v => {
        const res = validateSetting(s, v);
        if (res) {
          badge.textContent = res.msg;
          badge.style.color = res.ok ? 'var(--ok)' : 'var(--bad)';
          badge.hidden = false;
        } else {
          badge.textContent = s.help || '';
          badge.style.color = 'var(--muted)';
          badge.hidden = !badge.textContent;
        }
      };

      const markChange = v => {
        if (valuesEqual(s, v, values[s.key])) {
          delete dirty[s.key];
        } else {
          dirty[s.key] = v;
        }
        row.classList.toggle('dirty', Object.prototype.hasOwnProperty.call(dirty, s.key));
        updateDirtyBadge();
        applyValidation(v);
        checkPinConflict();
        refreshShowIfVisibility();
      };

      if (s.type === 'bool') {
        const lbl = document.createElement('label');
        lbl.className = 'chk-row';
        const inp = document.createElement('input');
        inp.type = 'checkbox';
        inp.checked = Boolean(curVal);
        const sp = document.createElement('span');
        sp.textContent = inp.checked ? 'Enabled' : 'Disabled';
        inp.addEventListener('change', () => {
          sp.textContent = inp.checked ? 'Enabled' : 'Disabled';
          markChange(inp.checked);
        });
        lbl.append(inp, sp);
        row.append(lbl);
      } else if (s.type === 'enum' && Array.isArray(s.choices)) {
        const sel = document.createElement('select');
        s.choices.forEach((ch, idx) => {
          const opt = document.createElement('option');
          opt.value = String(idx);
          opt.textContent = (s.labels && s.labels[idx]) ? s.labels[idx] : ch;
          if (Number(curVal) === idx || curVal === ch) opt.selected = true;
          sel.append(opt);
        });
        sel.addEventListener('change', () => markChange(Number(sel.value)));
        row.append(sel);
      } else if (s.type === 'int' && s.mask && Array.isArray(s.choices)) {
        const grid = document.createElement('div');
        grid.className = 'mask-grid';
        let bitVal = Number(curVal) || 0;
        s.choices.forEach((ch, idx) => {
          const lbl = document.createElement('label');
          lbl.className = 'chk-row';
          const inp = document.createElement('input');
          inp.type = 'checkbox';
          inp.checked = ((bitVal >> idx) & 1) !== 0;
          inp.addEventListener('change', () => {
            if (inp.checked) bitVal |= (1 << idx);
            else bitVal &= ~(1 << idx);
            markChange(bitVal);
          });
          lbl.append(inp, document.createTextNode((s.labels && s.labels[idx]) || ch));
          grid.append(lbl);
        });
        row.append(grid);
      } else if (s.type === 'int') {
        const wrap = document.createElement('div');
        wrap.className = 'row';
        const inp = document.createElement('input');
        inp.type = 'number';
        inp.style.flex = '1';
        if (s.min != null) inp.min = String(s.min);
        if (s.max != null) inp.max = String(s.max);
        inp.value = curVal != null ? String(curVal) : '0';
        inp.addEventListener('input', () => markChange(Number(inp.value)));
        wrap.append(inp);
        if (s.unit) {
          const u = document.createElement('span');
          u.className = 'pill';
          u.textContent = s.unit;
          wrap.append(u);
        }
        row.append(wrap);
      } else {
        const inp = document.createElement('input');
        inp.type = s.secret ? 'password' : 'text';
        inp.value = curVal != null ? String(curVal) : '';
        if (s.secret) inp.placeholder = '(secret - enter new value to replace)';
        inp.addEventListener('input', () => markChange(inp.value));
        row.append(inp);
      }

      applyValidation(curVal);
      row.append(badge);
      row.hidden = !isSettingVisible(s);
      rowMap.set(s.key, { def: s, row, applyValidation });
      setList.append(row);
    }
  }

  async function refreshProfiles() {
    try {
      const data = await api.getJson('/api/v1/profiles');
      if (data._auth) return;
      profSelect.textContent = '';
      for (const p of (Array.isArray(data.profiles) ? data.profiles : [])) {
        const opt = document.createElement('option');
        opt.value = String(p.id);
        opt.textContent = `${p.name || ('Profile ' + p.id)}${p.id === data.active ? ' (active)' : ''}`;
        if (p.id === data.active) opt.selected = true;
        profSelect.append(opt);
      }
    } catch (_) {}
  }

  async function refreshSettings() {
    try {
      setNote(setNoteEl, 'Loading /api/v1/settings/schema and current values...', '');
      const [sc, vals, pins] = await Promise.all([
        api.getJson('/api/v1/settings/schema'),
        api.getJson('/api/v1/settings'),
        api.getJson('/api/v1/pins').catch(() => null),
      ]);
      cachedPins = pins;
      refreshProfiles();
      if (sc._auth || vals._auth) {
        setNote(setNoteEl, 'Sign in first to view or edit settings.', 'warn');
        return;
      }
      schema = sc;
      schemaByKey = new Map();
      for (const def of (sc.settings || [])) schemaByKey.set(def.key, def);
      values = vals || {};
      dirty = {};
      updateDirtyBadge();

      setSections.textContent = '';
      const mkSecBtn = (id, label) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.textContent = label;
        b.className = activeSection === id ? 'active' : '';
        b.addEventListener('click', () => {
          activeSection = id;
          setSections.querySelectorAll('button').forEach(x => x.classList.toggle('active', x === b));
          renderSettingsList();
        });
        setSections.append(b);
      };
      mkSecBtn('all', `All (${(sc.settings || []).length})`);
      for (const sec of (sc.sections || [])) mkSecBtn(sec.id, sec.title || sec.id);

      setNote(setNoteEl, `Loaded ${(sc.settings || []).length} settings across ${(sc.sections || []).length} sections.`, 'ok');
      checkPinConflict();
      renderSettingsList();
    } catch (err) {
      setNote(setNoteEl, 'Settings load failed: ' + err.message, 'bad');
    }
  }

  async function saveSettings() {
    const keys = Object.keys(dirty);
    if (!keys.length) return;
    try {
      setNote(setNoteEl, `Saving ${keys.length} setting(s)...`, '');
      const updated = await api.putJson('/api/v1/settings', dirty);
      values = updated && Object.keys(updated).length ? updated : Object.assign({}, values, dirty);
      dirty = {};
      updateDirtyBadge();
      setNote(setNoteEl, `Saved ${keys.join(', ')} successfully.`, 'ok');
      renderSettingsList();
      if (typeof onSettingsSaved === 'function') onSettingsSaved();
    } catch (err) {
      setNote(setNoteEl, 'Save rejected: ' + err.message, 'bad');
    }
  }

  setSearch.addEventListener('input', renderSettingsList);
  $('btn-set-reload').addEventListener('click', refreshSettings);
  btnSetSave.addEventListener('click', saveSettings);
  $('btn-prof-refresh').addEventListener('click', refreshProfiles);
  $('btn-prof-select').addEventListener('click', async () => {
    const id = Number(profSelect.value);
    if (!Number.isFinite(id)) return;
    await onAction('/api/v1/profiles/select', { id });
    refreshProfiles();
    refreshSettings();
    if (typeof onSettingsSaved === 'function') onSettingsSaved();
  });

  return {
    isLoaded: () => Boolean(schema),
    refreshSettings,
  };
}

// --- Region: System info, OTA, Logs & Screen Text OCR ---
function createSystemView({ store, api, modal, getBridge, onAction, onRefreshAll, onAuthNeeded }) {
  const sysKv = $('sys-kv');
  const otaSlotsRow = $('ota-slots-row');
  const trialBar = $('trial-bar');
  const trialPill = $('trial-pill');
  const dumpBar = $('dump-bar');
  const dumpPill = $('dump-pill');
  const otaTrialChk = $('ota-trial-chk');
  const otaFile = $('ota-file');
  const btnOtaUpload = $('btn-ota-upload');
  const otaProgWrap = $('ota-prog-wrap');
  const otaProgLabel = $('ota-prog-label');
  const otaProgPct = $('ota-prog-pct');
  const otaProgBar = $('ota-prog-bar');
  const otaNote = $('ota-note');
  const logFilter = $('log-filter');
  const logBox = $('log-box');

  let cachedLogText = '';

  function fmtBytes(n) {
    const bridge = getBridge();
    return bridge ? bridge.format.bytes(n) : `${Math.round((n || 0) / 1024)} KiB`;
  }

  function fmtDuration(secs) {
    const bridge = getBridge();
    if (bridge) return bridge.format.duration(secs);
    const m = Math.floor((secs || 0) / 60);
    return `${Math.floor(m / 60)}h ${m % 60}m`;
  }

  function renderKv(rows) {
    sysKv.textContent = '';
    for (const [k, v] of rows) {
      const dt = document.createElement('dt');
      dt.textContent = k;
      const dd = document.createElement('dd');
      dd.textContent = v;
      sysKv.append(dt, dd);
    }
  }

  function renderFilteredLog() {
    const q = logFilter.value.trim().toLowerCase();
    if (!q) {
      logBox.textContent = cachedLogText || '(empty)';
      return;
    }
    const lines = cachedLogText.split('\n').filter(l => l.toLowerCase().includes(q));
    logBox.textContent = lines.length ? lines.join('\n') : '(no matching log lines)';
  }

  async function refreshLogs() {
    try {
      cachedLogText = await api.getText('/api/v1/system/log');
      renderFilteredLog();
    } catch (err) {
      logBox.textContent = 'Log fetch failed: ' + err.message;
    }
  }

  async function refreshOcr() {
    try {
      const txt = await api.getText('/api/v1/screen/text');
      logBox.textContent = txt || '(no text screen detected)';
    } catch (err) {
      logBox.textContent = 'Screen text error: ' + err.message;
    }
  }

  async function uploadOtaFirmware() {
    const file = otaFile.files && otaFile.files[0];
    if (!file) {
      otaNote.hidden = false;
      setNote(otaNote, 'Choose a .bin firmware image first.', 'warn');
      return;
    }
    const trial = otaTrialChk.checked;
    const sizeText = fmtBytes(file.size);
    const ok = await modal.confirm({
      title: 'Flash Firmware OTA',
      message: `Flash ${file.name} (${sizeText})${trial ? ' in 180s trial mode' : ''}?`,
      okLabel: 'Upload & Flash',
      danger: !trial,
    });
    if (!ok) return;

    otaProgWrap.hidden = false;
    otaNote.hidden = false;
    otaProgLabel.textContent = 'Uploading...';
    otaProgPct.textContent = '0%';
    otaProgBar.style.width = '0%';
    btnOtaUpload.disabled = true;

    const upload = api.uploadOta(file, {
      trial,
      onProgress: ({ pct }) => {
        otaProgPct.textContent = pct + '%';
        otaProgBar.style.width = pct + '%';
      },
    });
    setNote(otaNote, `Uploading ${file.name} to ${upload.url}...`, 'warn');

    try {
      await upload.promise;
      setNote(otaNote, 'Firmware flashed! Device is rebooting (~15s)...', 'ok');
    } catch (err) {
      setNote(otaNote, err.message, err.status === 0 ? 'warn' : 'bad');
    } finally {
      btnOtaUpload.disabled = false;
    }
  }

  async function refreshTelemetry() {
    try {
      const [vid, sys] = await Promise.all([
        api.getJson('/api/v1/video/status'),
        api.getJson('/api/v1/system/info'),
      ]);
      if (vid._auth || sys._auth) {
        store.update('video', {
          signalText: 'Auth required',
          signalTone: 'warn',
          stageMsg: 'Authentication is enabled. Sign in using the overlay.',
        });
        store.update('system', { pillText: 'Sign in required', pillTone: 'warn' });
        if (typeof onAuthNeeded === 'function') onAuthNeeded();
        return;
      }

      if (vid.signal) {
        store.update('video', {
          signalText: `${vid.width}x${vid.height}@${vid.inputHz}Hz | ${vid.fps} fps | ${vid.codec}`,
          signalTone: 'ok',
        });
      } else {
        store.update('video', { signalText: 'No HDMI signal', signalTone: 'warn' });
      }

      const revMajor = Math.floor((sys.chipRev || 0) / 100);
      const revMinor = (sys.chipRev || 0) % 100;
      const revStr = sys.chipRev ? `ESP32-P4 v${revMajor}.${revMinor}` : 'ESP32-P4';
      store.update('system', {
        pillText: `${revStr} | ${sys.tempC} C`,
        pillTone: 'ok',
        info: sys,
      });

      const trial = sys.trialSeconds || 0;
      trialBar.hidden = trial <= 0;
      if (trial > 0) setPill(trialPill, `Trial OTA: ${fmtDuration(trial)} left`, 'warn');

      const dumpBytes = sys.crashDumpBytes || 0;
      dumpBar.hidden = dumpBytes <= 0;
      if (dumpBytes > 0) setPill(dumpPill, `Crash dump: ${fmtBytes(dumpBytes)}`, 'bad');

      otaSlotsRow.textContent = '';
      for (const sl of (Array.isArray(sys.ota) ? sys.ota : [])) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = sl.running ? 'active' : '';
        b.disabled = Boolean(sl.running || !sl.version);
        b.textContent = `${sl.label}: ${sl.version || 'empty'}${sl.running ? ' (running)' : ''}`;
        if (!sl.running && sl.version) {
          b.addEventListener('click', async () => {
            const ok = await modal.confirm({
              title: 'Switch Boot Slot',
              message: `Switch boot slot to ${sl.label} (${sl.version}) and restart?`,
              okLabel: 'Switch & Restart',
              danger: true,
            });
            if (ok) onAction('/api/v1/system/boot-slot', { label: sl.label });
          });
        }
        otaSlotsRow.append(b);
      }

      const rtcStr = sys.rtc
        ? `${sys.rtcChip || 'present'}${sys.boardTempC != null ? ` (${sys.boardTempC} C)` : ''}`
        : 'not detected';
      const net = sys.net || {};
      renderKv([
        ['Firmware', `${sys.version || '?'} (${sys.partition || '?'})`],
        ['Built', sys.built || '?'],
        ['ESP-IDF', `${sys.idf || '?'} | ${revStr}`],
        ['Board', sys.boardId || '?'],
        ['Network', `${net.active || '?'} | ${net.ip4 || '--'} (${net.hostname || '--'})`],
        ['SoC / RTC', `${sys.tempC} C | RTC: ${rtcStr}`],
        ['Memory', `Internal ${fmtBytes(sys.internalFree || 0)} (max ${fmtBytes(sys.internalLargest || 0)}) | PSRAM ${fmtBytes(sys.psramFree || 0)}`],
        ['Uptime', fmtDuration(sys.uptimeSeconds || 0)],
      ]);
    } catch (_) {
      store.update('system', { pillText: 'Telemetry error', pillTone: 'warn' });
    }
  }

  $('btn-refresh').addEventListener('click', () => {
    if (typeof onRefreshAll === 'function') onRefreshAll();
  });
  $('btn-sys-restart').addEventListener('click', async () => {
    const ok = await modal.confirm({
      title: 'Restart ESP-KVM',
      message: 'Restart ESP-KVM now? Active video, HID, and media sessions will briefly disconnect.',
      okLabel: 'Restart',
      danger: true,
    });
    if (ok) onAction('/api/v1/system/restart');
  });
  $('btn-log-refresh').addEventListener('click', refreshLogs);
  $('btn-ocr-refresh').addEventListener('click', refreshOcr);
  logFilter.addEventListener('input', renderFilteredLog);
  $('btn-ota-upload').addEventListener('click', uploadOtaFirmware);
  $('btn-ota-keep').addEventListener('click', async () => {
    await onAction('/api/v1/system/update/keep');
    refreshTelemetry();
  });
  $('btn-ota-rollback').addEventListener('click', async () => {
    const ok = await modal.confirm({
      title: 'Rollback Trial Firmware',
      message: 'Rollback trial firmware and reboot into the previous OTA slot?',
      okLabel: 'Rollback',
      danger: true,
    });
    if (ok) onAction('/api/v1/system/update/rollback');
  });
  $('btn-dump-erase').addEventListener('click', async () => {
    try {
      await api.delJson('/api/v1/system/coredump');
      refreshTelemetry();
    } catch (_) {}
  });

  return {
    hasCachedLogs: () => Boolean(cachedLogText),
    refreshTelemetry,
    refreshLogs,
  };
}

// --- Application bootstrap ---
async function bootstrapApp() {
  const store = createStore();
  let bridge = null;
  let telemetryTimer = null;
  let liveStarted = false;
  let disposed = false;

  const getBridge = () => bridge;

  const api = createApiClient({
    onUnauthorized() {
      stopAuthenticatedServices();
      store.update('auth', { authenticated: false, required: true, modalOpen: true });
    },
  });

  const modal = createModalView();

  async function postAction(url, bodyObj) {
    try {
      const parsed = await api.postJson(url, bodyObj);
      const summary = Object.keys(parsed).length ? ': ' + JSON.stringify(parsed).slice(0, 120) : '';
      store.update('ui', { actionNoteText: `${url} -> OK${summary}`, actionNoteTone: 'ok' });
      return true;
    } catch (err) {
      store.update('ui', { actionNoteText: `${url} failed: ${err.message}`, actionNoteTone: 'bad' });
      return false;
    }
  }

  let stageView = null;
  let serialView = null;
  let usbMediaView = null;
  let automationView = null;
  let securityView = null;
  let settingsView = null;
  let systemView = null;
  let authView = null;

  const controlTransport = new ControlTransport({ store, getBridge });
  const videoTransport = new VideoTransport({
    store,
    getBridge,
    onFrame: (src, w, h) => { if (stageView) stageView.drawFrame(src, w, h); },
  });
  const serialTransport = new SerialTransport({
    store,
    getBridge,
    onVtDirty: () => { if (serialView) serialView.scheduleRender(); },
  });
  const mediaTransport = new MediaTransport({
    store,
    getBridge,
    onMediaChanged: () => { if (usbMediaView) usbMediaView.refreshMedia(); },
  });

  function startAuthenticatedServices() {
    if (disposed || !bridge) return;
    if (!liveStarted) {
      liveStarted = true;
      controlTransport.connect();
      videoTransport.connect();
      usbMediaView.refreshUsb();
      systemView.refreshTelemetry();
      clearInterval(telemetryTimer);
      telemetryTimer = setInterval(() => systemView.refreshTelemetry(), 3000);
    } else {
      controlTransport.connect();
      videoTransport.connect();
      usbMediaView.refreshUsb();
      systemView.refreshTelemetry();
    }
  }

  function stopAuthenticatedServices() {
    liveStarted = false;
    clearInterval(telemetryTimer);
    telemetryTimer = null;
    controlTransport.close();
    videoTransport.close();
    serialTransport.close();
    mediaTransport.close();
  }

  createHeaderView({ store, getBridge });
  authView = createAuthView({
    store,
    api,
    onAuthenticated: () => startAuthenticatedServices(),
    onSignedOut: () => stopAuthenticatedServices(),
  });
  stageView = createStageView({
    store,
    controlTransport,
    videoTransport,
    onAction: postAction,
  });
  const controlView = createControlView({
    store,
    getBridge,
    controlTransport,
    onAction: postAction,
  });
  serialView = createSerialView({
    store,
    api,
    getBridge,
    serialTransport,
  });
  usbMediaView = createUsbMediaView({
    store,
    api,
    getBridge,
    mediaTransport,
  });
  automationView = createAutomationView({
    api,
    getBridge,
    onAction: postAction,
  });
  securityView = createSecurityView({
    api,
    modal,
    refreshAuthSession: () => authView.refreshAuthSession(),
  });
  settingsView = createSettingsView({
    store,
    api,
    getBridge,
    onAction: postAction,
    onSettingsSaved: () => {
      usbMediaView.refreshUsb();
      systemView.refreshTelemetry();
    },
  });
  systemView = createSystemView({
    store,
    api,
    modal,
    getBridge,
    onAction: postAction,
    onRefreshAll: () => {
      systemView.refreshTelemetry();
      usbMediaView.refreshUsb();
    },
    onAuthNeeded: () => authView.refreshAuthSession(),
  });

  // Sidebar tab switching
  document.querySelectorAll('#sidebar-tabs button').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      store.update('ui', { activeTab: target });
      document.querySelectorAll('#sidebar-tabs button').forEach(b => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.toggle('active', p.id === 'tab-' + target));
      if (target === 'serial') {
        serialView.refreshSerialStatus();
        if (!serialTransport.isOpen()) serialTransport.connect();
      }
      if (target === 'usb') usbMediaView.refreshMedia();
      if (target === 'settings' && !settingsView.isLoaded()) settingsView.refreshSettings();
      if (target === 'auto') automationView.refreshAutomation();
      if (target === 'security') securityView.refreshSecurity();
      if (target === 'logs' && !systemView.hasCachedLogs()) systemView.refreshLogs();
    });
  });

  // Clean resource teardown on pagehide / beforeunload
  function cleanupOnExit() {
    if (disposed) return;
    disposed = true;
    stopAuthenticatedServices();
    if (bridge) {
      bridge.dispose();
      bridge = null;
    }
  }
  window.addEventListener('pagehide', cleanupOnExit);
  window.addEventListener('beforeunload', cleanupOnExit);

  // Ordered boot: await WASM -> await auth session -> open authenticated sockets & polling
  try {
    bridge = await loadWasmBridge('/app.wasm');
    store.update('wasm', {
      ready: true,
      abi: bridge.abi,
      byteLength: bridge.byteLength,
      error: '',
    });

    const [rows, cols] = serialView.parseSelectedSize();
    bridge.vt.ensureInit(rows, cols);
    serialView.renderNow();

    // Preserve window.__kvmVt contract for live verification scripts
    window.__kvmVt = {
      abi: bridge.abi,
      feed: s => {
        if (!bridge) return;
        serialTransport.feedIncoming(s);
        serialView.renderNow();
      },
      meta: () => (bridge ? bridge.vt.meta() : null),
      encodeKey: (key, opts) => {
        if (!bridge) return [];
        const o = opts || {};
        const mods = (o.shiftKey ? 1 : 0) | (o.altKey ? 2 : 0) | (o.ctrlKey ? 4 : 0) | (o.metaKey ? 8 : 0);
        return Array.from(bridge.vt.encodeDomKey(key, mods) || []);
      },
      reset: () => {
        if (!bridge) return;
        bridge.vt.reset();
        serialView.renderNow();
      },
      resize: (r, c) => {
        if (!bridge) return;
        bridge.vt.resize(r, c);
        serialView.renderNow();
      },
    };

    usbMediaView.renderPlanner();
    controlView.validateChord();
    controlView.validatePaste();
    automationView.validateCron();
    automationView.inspectRunbook();
  } catch (err) {
    store.update('wasm', { ready: false, error: err.message });
    setNote($('trim-note'), 'Failed to load /app.wasm: ' + err.message, 'bad');
    return;
  }

  const sess = await authView.refreshAuthSession();
  if (!sess.required || sess.authenticated) {
    startAuthenticatedServices();
  } else {
    store.update('video', {
      signalText: 'Auth required',
      signalTone: 'warn',
      stageMsg: 'Authentication is enabled. Sign in using the overlay.',
    });
    store.update('ws', { statusText: '/ws: sign in required', statusTone: 'warn' });
  }
}

bootstrapApp();
