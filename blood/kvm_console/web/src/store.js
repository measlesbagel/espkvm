// SPDX-FileCopyrightText: 2026 ESP-KVM contributors
// SPDX-License-Identifier: Apache-2.0

// Minimal reactive client state store (zero DOM dependencies).

function createStore() {
  const state = {
    auth: {
      loaded: false,
      required: false,
      authenticated: false,
      user: '',
      viewOnly: false,
      twoFactor: false,
      oidc: '',
      modalOpen: false,
      error: '',
      needCode: false,
    },
    wasm: {
      ready: false,
      abi: 0,
      byteLength: 0,
      error: '',
    },
    ws: {
      statusText: '/ws: waiting...',
      statusTone: '',
      connected: false,
      controlText: 'Control: --',
      controlTone: '',
      usbText: 'USB: --',
      usbTone: '',
      leds: 0,
      txCount: 0,
      kbdMod: 0,
      kbdHeld: 0,
      focused: false,
      pointerLocked: false,
    },
    video: {
      paused: false,
      decText: 'Decoder: waiting',
      decTone: '',
      stageMsg: 'Connecting to /video...',
      width: 0,
      height: 0,
      kind: '',
      fps: 0,
      signalText: 'Video: --',
      signalTone: '',
    },
    serial: {
      connected: false,
      statusText: 'Disconnected',
      statusTone: '',
      metaText: 'Click inside the terminal box to type interactively (arrows, Ctrl+C, vim/htop, ANSI colors), or use the quick-send bar below.',
      metaTone: '',
      vtMeta: null,
    },
    media: {
      active: false,
      connecting: false,
      pillText: 'Idle',
      pillTone: '',
      noteText: 'Open tab or click Refresh to inspect virtual media.',
      noteTone: '',
      reads: 0,
    },
    usb: {
      highSpeed: true,
      mask: 3,
      liveMask: null,
      fwSets: null,
      parityText: 'Parity: pending',
      parityTone: '',
    },
    settings: {
      schema: null,
      values: {},
      dirty: {},
      activeSection: 'all',
      search: '',
      pins: null,
      profiles: [],
      activeProfile: null,
      noteText: 'Open tab to load /api/v1/settings/schema and current values.',
      noteTone: '',
      pinConflictText: '',
      pinConflictTone: '',
    },
    security: {
      session: null,
      agentToken: null,
      tls: null,
      oidc: null,
    },
    automation: {
      runbooks: null,
      schedules: null,
      notify: null,
      mqtt: null,
      runbookList: [],
      scheduleList: [],
      notifyNoteText: 'Click Refresh to inspect notification status.',
      notifyNoteTone: '',
      statusText: 'Click Refresh to inspect runbooks and schedules.',
    },
    system: {
      pillText: 'Device: --',
      pillTone: '',
      info: null,
      cachedLogText: '',
      logFilter: '',
      ocrText: null,
    },
    ui: {
      activeTab: 'control',
      actionNoteText: 'Actions use authenticated POST with X-ESP-KVM CSRF header.',
      actionNoteTone: '',
    },
  };

  const listeners = new Map();

  function get(slice) {
    return slice ? state[slice] : state;
  }

  function update(slice, patchOrFn) {
    const prev = state[slice];
    if (!prev) throw new Error('Unknown store slice: ' + slice);
    const patch = typeof patchOrFn === 'function' ? patchOrFn(prev) : patchOrFn;
    if (!patch || typeof patch !== 'object') return prev;
    const next = Object.assign({}, prev, patch);
    state[slice] = next;
    const set = listeners.get(slice);
    if (set) {
      for (const fn of set) fn(next, prev);
    }
    return next;
  }

  function subscribe(slice, fn) {
    let set = listeners.get(slice);
    if (!set) {
      set = new Set();
      listeners.set(slice, set);
    }
    set.add(fn);
    return () => set.delete(fn);
  }

  return { get, update, subscribe };
}
