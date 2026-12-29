// SPDX-FileCopyrightText: 2026 ESP-KVM contributors
// SPDX-License-Identifier: Apache-2.0

// WebSocket transport classes for /ws, /video, /serial, and /ws/media.
// Zero direct DOM queries: transports push state into `store` and invoke callbacks.

function buildWsUrl(path) {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${location.host}${path}`;
}

class ControlTransport {
  constructor({ store, getBridge }) {
    this.store = store;
    this.getBridge = getBridge;
    this.ws = null;
    this.retryTimer = null;
    this.pingTimer = null;
    this.chordReleaseTimer = null;
    this.closed = false;
    this.mouseButtons = 0;
    this.lastAbsX = 16384;
    this.lastAbsY = 16384;
    this.txCount = 0;
  }

  _clearChordTimer() {
    if (this.chordReleaseTimer !== null) {
      clearTimeout(this.chordReleaseTimer);
      this.chordReleaseTimer = null;
    }
  }

  _syncKbdState() {
    const bridge = this.getBridge();
    if (!bridge) return;
    const snap = bridge.ws.kbdSnapshot();
    this.store.update('ws', {
      txCount: this.txCount,
      kbdMod: snap.mod,
      kbdHeld: snap.heldCount,
    });
  }

  _sendFrame(frame) {
    if (!frame || !this.ws || this.ws.readyState !== WebSocket.OPEN) return false;
    this.ws.send(frame);
    this.txCount++;
    return true;
  }

  connect() {
    const bridge = this.getBridge();
    if (!bridge) return;
    this.closed = false;
    clearTimeout(this.retryTimer);
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    this.store.update('ws', { statusText: '/ws: connecting...', statusTone: 'warn', connected: false });
    const sock = new WebSocket(buildWsUrl('/ws'));
    sock.binaryType = 'arraybuffer';
    this.ws = sock;

    sock.addEventListener('open', () => {
      if (this.ws !== sock) return;
      this.store.update('ws', { statusText: '/ws: connected', statusTone: 'ok', connected: true });
      this.sendPing();
      clearInterval(this.pingTimer);
      this.pingTimer = setInterval(() => this.sendPing(), 10000);
    });

    sock.addEventListener('message', ev => {
      if (this.ws !== sock) return;
      this._handleMessage(ev.data);
    });

    sock.addEventListener('close', () => {
      if (this.ws !== sock) return;
      clearInterval(this.pingTimer);
      this.pingTimer = null;
      this.ws = null;
      this._clearChordTimer();
      this.store.update('ws', {
        connected: false,
        statusText: this.closed ? '/ws: disconnected' : '/ws: reconnecting...',
        statusTone: this.closed ? '' : 'warn',
        controlText: 'Control: --',
        controlTone: '',
      });
      if (!this.closed) {
        this.retryTimer = setTimeout(() => this.connect(), 2000);
      }
    });

    sock.addEventListener('error', () => {
      if (this.ws !== sock) return;
      this.store.update('ws', { statusText: '/ws: error', statusTone: 'bad' });
    });
  }

  close() {
    this.closed = true;
    clearTimeout(this.retryTimer);
    this.retryTimer = null;
    clearInterval(this.pingTimer);
    this.pingTimer = null;
    this._clearChordTimer();
    const sock = this.ws;
    this.ws = null;
    if (sock) {
      try { sock.close(); } catch (_) {}
    }
    this.store.update('ws', {
      connected: false,
      statusText: '/ws: disconnected',
      statusTone: '',
      controlText: 'Control: --',
      controlTone: '',
    });
  }

  _handleMessage(data) {
    const bridge = this.getBridge();
    if (!bridge || !(data instanceof ArrayBuffer)) return;
    const msg = bridge.ws.decodeD2c(new Uint8Array(data));
    if (!msg) return;
    if (msg.op === KVM_PROTO.WS_D2C_STATUS) {
      const ready = (msg.flags & 1) !== 0;
      const alive = (msg.flags & 2) !== 0;
      this.store.update('ws', {
        usbText: ready ? 'USB: ready' : alive ? 'USB: bus alive' : 'USB: detached',
        usbTone: ready ? 'ok' : alive ? 'warn' : 'bad',
        leds: msg.leds,
      });
    } else if (msg.op === KVM_PROTO.WS_D2C_CONTROL) {
      const label = bridge.ws.controlLabel(msg.state);
      const tone = (msg.state === KVM_PROTO.CTRL_YOU || msg.state === KVM_PROTO.CTRL_FREE)
        ? 'ok'
        : 'warn';
      this.store.update('ws', { controlText: label, controlTone: tone });
    } else if (msg.op === KVM_PROTO.WS_D2C_UPDATE) {
      const phaseLabel = bridge.ws.updatePhaseLabel(msg.phase);
      const tone = msg.phase === 3 ? 'bad' : 'warn';
      this.store.update('ws', {
        statusText: `OTA ${phaseLabel} (${msg.percent}%)`,
        statusTone: tone,
      });
    } else if (msg.op === KVM_PROTO.WS_D2C_PONG) {
      this.store.update('ws', { statusText: '/ws: connected', statusTone: 'ok' });
    }
  }

  sendPing() {
    const bridge = this.getBridge();
    if (bridge) this._sendFrame(bridge.ws.encodePing());
  }

  sendTakeover() {
    const bridge = this.getBridge();
    if (bridge) this._sendFrame(bridge.ws.encodeTakeover());
  }

  sendReleaseAll() {
    this._clearChordTimer();
    const bridge = this.getBridge();
    if (!bridge) return;
    bridge.ws.kbdClear();
    this.mouseButtons = 0;
    this._sendFrame(bridge.ws.encodeReleaseAll());
    this._syncKbdState();
  }

  sendCurrentKeyboard() {
    const bridge = this.getBridge();
    if (!bridge) return;
    this._sendFrame(bridge.ws.encodeKeyboard());
    this._syncKbdState();
  }

  sendParsedChord(chordStr) {
    const bridge = this.getBridge();
    if (!bridge) return false;
    const parsed = bridge.validate.parseChord(chordStr);
    if (parsed.rc !== 0) return false;
    this._clearChordTimer();
    bridge.ws.kbdSetChord(parsed.mod, parsed.code);
    this.sendCurrentKeyboard();
    this.chordReleaseTimer = setTimeout(() => {
      this.chordReleaseTimer = null;
      this.sendReleaseAll();
    }, 110);
    return true;
  }

  handleHidKey(domCode, pressed) {
    const bridge = this.getBridge();
    if (!bridge || !domCode) return false;
    const usage = bridge.ws.hidUsageFromCode(domCode);
    if (!usage) return false;
    if (bridge.ws.kbdApply(usage, pressed)) {
      this.sendCurrentKeyboard();
    }
    return true;
  }

  sendMouseAbs(buttons, rx, ry, width, height, wheel, pan) {
    const bridge = this.getBridge();
    if (!bridge || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.mouseButtons = buttons & 0x1f;
    if (width > 1 && height > 1) {
      this.lastAbsX = bridge.ws.absCoord(Math.round(rx), Math.round(width));
      this.lastAbsY = bridge.ws.absCoord(Math.round(ry), Math.round(height));
    }
    const w = Math.max(-127, Math.min(127, wheel | 0));
    const p = Math.max(-127, Math.min(127, pan | 0));
    this._sendFrame(bridge.ws.encodeMouseAbs(this.mouseButtons, this.lastAbsX, this.lastAbsY, w, p));
    this._syncKbdState();
  }

  sendMouseRel(buttons, dx, dy, wheel, pan) {
    const bridge = this.getBridge();
    if (!bridge || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.mouseButtons = buttons & 0x1f;
    const cdx = Math.max(-32767, Math.min(32767, Math.round(dx || 0)));
    const cdy = Math.max(-32767, Math.min(32767, Math.round(dy || 0)));
    const w = Math.max(-127, Math.min(127, wheel | 0));
    const p = Math.max(-127, Math.min(127, pan | 0));
    this._sendFrame(bridge.ws.encodeMouseRel(this.mouseButtons, cdx, cdy, w, p));
    this._syncKbdState();
  }
}

class VideoTransport {
  constructor({ store, getBridge, onFrame }) {
    this.store = store;
    this.getBridge = getBridge;
    this.onFrame = onFrame;
    this.ws = null;
    this.retryTimer = null;
    this.closed = false;
    this.paused = false;
    this.useAcks = false;
    this.decoder = null;
    this.codec = '';
    this.needKey = true;
    this.jpegBusy = false;
    this.gen = 0;

    this.hasLastSeq = false;
    this.lastSeq = 0;
    this.hasLastPts = false;
    this.lastPtsMs = 0;
    this.monoPtsUs = 0;

    this.renderedFrames = 0;
    this.lastFpsStamp = performance.now();
    this.shownFps = 0;
    this.drawnOnce = false;
    this.lastKind = '';
    this.lastW = 0;
    this.lastH = 0;
  }

  _sendAck() {
    const bridge = this.getBridge();
    if (!bridge || !this.useAcks || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    const frame = bridge.video.encodeAck();
    if (frame) this.ws.send(frame);
  }

  requestKeyframe() {
    const bridge = this.getBridge();
    if (!bridge || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    const frame = bridge.video.encodeSubPicture();
    if (frame) this.ws.send(frame);
  }

  _nextMonotonicPtsUs(ptsMs) {
    const p = ptsMs & 0xffff;
    if (!this.hasLastPts) {
      this.hasLastPts = true;
      this.lastPtsMs = p;
      this.monoPtsUs = p * 1000;
      return this.monoPtsUs;
    }
    const deltaMs = (p - this.lastPtsMs) & 0xffff;
    this.lastPtsMs = p;
    if (deltaMs === 0 || deltaMs > 30000) {
      this.monoPtsUs += 1000;
    } else {
      this.monoPtsUs += deltaMs * 1000;
    }
    return this.monoPtsUs;
  }

  _noteFrameDrawn(kind, w, h) {
    this.renderedFrames++;
    const now = performance.now();
    const geomChanged = !this.drawnOnce || this.lastKind !== kind || this.lastW !== w || this.lastH !== h;
    if (geomChanged) {
      this.drawnOnce = true;
      this.lastKind = kind;
      this.lastW = w;
      this.lastH = h;
      const fpsLabel = this.shownFps > 0 ? `${this.shownFps} fps` : 'live';
      this.store.update('video', {
        stageMsg: '',
        kind,
        width: w,
        height: h,
        decText: `${kind} ${w}x${h} | ${fpsLabel}`,
        decTone: 'ok',
      });
    }
    if (now - this.lastFpsStamp >= 1000) {
      this.shownFps = Math.round((this.renderedFrames * 1000) / (now - this.lastFpsStamp));
      this.renderedFrames = 0;
      this.lastFpsStamp = now;
      this.store.update('video', {
        stageMsg: '',
        kind,
        width: w,
        height: h,
        fps: this.shownFps,
        decText: `${kind} ${w}x${h} | ${this.shownFps} fps`,
        decTone: 'ok',
      });
    }
  }

  _resetDecoder() {
    if (this.decoder) {
      try { this.decoder.close(); } catch (_) {}
      this.decoder = null;
    }
    this.codec = '';
    this.needKey = true;
  }

  _ensureDecoder(avc1Val) {
    if (typeof VideoDecoder === 'undefined') {
      this.store.update('video', {
        decText: 'WebCodecs unavailable (needs HTTPS)',
        decTone: 'bad',
        stageMsg: 'H.264 requires WebCodecs (open over HTTPS or switch codec to MJPEG).',
      });
      return false;
    }
    const bridge = this.getBridge();
    const codec = avc1Val
      ? bridge.video.h264FmtAvc1(avc1Val)
      : (this.codec || bridge.video.h264FmtAvc1(0));
    if (this.decoder && this.decoder.state === 'configured' && this.codec === codec) {
      return true;
    }
    this._resetDecoder();
    const sessionGen = this.gen;
    try {
      this.decoder = new VideoDecoder({
        output: frame => {
          if (this.closed || sessionGen !== this.gen) {
            frame.close();
            return;
          }
          const w = frame.displayWidth || frame.codedWidth;
          const h = frame.displayHeight || frame.codedHeight;
          try {
            if (typeof this.onFrame === 'function') this.onFrame(frame, w, h);
          } finally {
            frame.close();
          }
          this._noteFrameDrawn('H.264', w, h);
        },
        error: () => {
          if (this.closed || sessionGen !== this.gen) return;
          this.store.update('video', { decText: 'H.264 error: recovering', decTone: 'warn' });
          this._resetDecoder();
          this.requestKeyframe();
        },
      });
      this.decoder.configure({ codec, optimizeForLatency: true });
      this.codec = codec;
      this.needKey = true;
      this.store.update('video', { decText: `H.264 (${codec})`, decTone: 'ok' });
      return true;
    } catch (err) {
      this.store.update('video', {
        decText: 'H.264 config failed',
        decTone: 'bad',
        stageMsg: 'VideoDecoder configure failed: ' + err.message,
      });
      this._resetDecoder();
      return false;
    }
  }

  _handleMessage(data) {
    const bridge = this.getBridge();
    if (!bridge || !(data instanceof ArrayBuffer)) return;
    const raw = new Uint8Array(data);
    if (raw.length === 1 && raw[0] === KVM_PROTO.WS_D2C_VIDEO_ACKS) {
      this.useAcks = true;
      return;
    }
    if (raw.length < 12) return;
    if (this.paused) {
      this._sendAck();
      return;
    }

    const hdr = bridge.video.decodeHdr(raw);
    if (!hdr) return;
    const payload = raw.subarray(12);
    if (!payload.length) {
      this._sendAck();
      return;
    }

    const seqStatus = bridge.video.stepSeq(this.hasLastSeq, this.lastSeq, hdr.seq);
    this.hasLastSeq = true;
    this.lastSeq = hdr.seq;
    if (seqStatus === KVM_PROTO.VIDEO_SEQ_DUP) {
      this._sendAck();
      return;
    }
    const missed = seqStatus === KVM_PROTO.VIDEO_SEQ_GAP;

    if (hdr.payloadType === KVM_PROTO.VIDEO_TYPE_JPEG) {
      if (this.jpegBusy) {
        this._sendAck();
        return;
      }
      this.jpegBusy = true;
      const sessionGen = this.gen;
      const blob = new Blob([payload], { type: 'image/jpeg' });
      createImageBitmap(blob)
        .then(bmp => {
          if (this.closed || sessionGen !== this.gen) {
            bmp.close();
            return;
          }
          const w = hdr.width || bmp.width;
          const h = hdr.height || bmp.height;
          try {
            if (typeof this.onFrame === 'function') this.onFrame(bmp, bmp.width, bmp.height);
          } finally {
            bmp.close();
          }
          this._noteFrameDrawn('JPEG', w, h);
        })
        .catch(() => {})
        .finally(() => {
          this.jpegBusy = false;
          this._sendAck();
        });
      return;
    }

    if (hdr.payloadType === KVM_PROTO.VIDEO_TYPE_H264) {
      const info = bridge.video.h264Inspect(payload);
      if (missed && !info.isKey) this.requestKeyframe();
      if (!this._ensureDecoder(info.avc1)) {
        this._sendAck();
        return;
      }
      if (this.needKey && !info.isKey) {
        this.requestKeyframe();
        this._sendAck();
        return;
      }
      if (this.decoder.decodeQueueSize > 4 && !info.isKey) {
        this.needKey = true;
        this.requestKeyframe();
        this._sendAck();
        return;
      }
      try {
        this.decoder.decode(new EncodedVideoChunk({
          type: info.isKey ? 'key' : 'delta',
          timestamp: this._nextMonotonicPtsUs(hdr.ptsMs),
          data: payload,
        }));
        if (info.isKey) this.needKey = false;
      } catch (_) {
        this._resetDecoder();
        this.requestKeyframe();
      }
      this._sendAck();
    }
  }

  connect() {
    const bridge = this.getBridge();
    if (!bridge || this.paused) return;
    this.closed = false;
    clearTimeout(this.retryTimer);
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    this.gen++;
    this.useAcks = false;
    this.hasLastSeq = false;
    this.lastSeq = 0;
    this.hasLastPts = false;
    this.lastPtsMs = 0;
    this.monoPtsUs = 0;
    this.needKey = true;
    this.drawnOnce = false;
    this.renderedFrames = 0;
    this.lastFpsStamp = performance.now();

    this.store.update('video', { decText: '/video: connecting...', decTone: 'warn' });
    const sock = new WebSocket(buildWsUrl('/video'));
    sock.binaryType = 'arraybuffer';
    this.ws = sock;

    sock.addEventListener('open', () => {
      if (this.ws !== sock) return;
      this.requestKeyframe();
      this.store.update('video', { decText: '/video: waiting keyframe', decTone: 'warn' });
    });

    sock.addEventListener('message', ev => {
      if (this.ws !== sock) return;
      this._handleMessage(ev.data);
    });

    sock.addEventListener('close', () => {
      if (this.ws !== sock) return;
      this.ws = null;
      this._resetDecoder();
      if (!this.paused && !this.closed) {
        this.store.update('video', {
          decText: '/video: reconnecting...',
          decTone: 'warn',
          stageMsg: 'Video stream reconnecting (sign in if authentication is enabled).',
        });
        this.retryTimer = setTimeout(() => this.connect(), 1500);
      }
    });

    sock.addEventListener('error', () => {
      if (this.ws !== sock) return;
      this.store.update('video', { decText: '/video: error', decTone: 'bad' });
    });
  }

  setPaused(paused) {
    this.paused = Boolean(paused);
    this.store.update('video', { paused: this.paused });
    if (this.paused) {
      this.store.update('video', { stageMsg: 'Stream paused', decText: 'Paused', decTone: '' });
    } else {
      this.store.update('video', { stageMsg: '' });
      this.needKey = true;
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) this.connect();
      else this.requestKeyframe();
    }
  }

  forceKeyframe() {
    this.paused = false;
    this.needKey = true;
    this.store.update('video', { paused: false });
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) this.connect();
    else this.requestKeyframe();
  }

  onDocumentVisible() {
    if (!this.paused && !this.closed) {
      this.needKey = true;
      this.requestKeyframe();
    }
  }

  close() {
    this.closed = true;
    this.gen++;
    clearTimeout(this.retryTimer);
    this.retryTimer = null;
    this._resetDecoder();
    const sock = this.ws;
    this.ws = null;
    if (sock) {
      try { sock.close(); } catch (_) {}
    }
  }
}

class SerialTransport {
  constructor({ store, getBridge, onVtDirty }) {
    this.store = store;
    this.getBridge = getBridge;
    this.onVtDirty = onVtDirty;
    this.ws = null;
  }

  isOpen() {
    return Boolean(this.ws && this.ws.readyState === WebSocket.OPEN);
  }

  isActive() {
    return Boolean(this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING));
  }

  connect() {
    const bridge = this.getBridge();
    if (!bridge) return;
    if (this.isActive()) return;
    bridge.vt.ensureInit(24, 80);
    this.store.update('serial', { statusText: 'Connecting...', statusTone: 'warn', connected: false });

    const sock = new WebSocket(buildWsUrl('/serial'));
    sock.binaryType = 'arraybuffer';
    this.ws = sock;

    sock.addEventListener('open', () => {
      if (this.ws !== sock) return;
      const sub = bridge.serial.encodeSub();
      if (sub) sock.send(sub);
      this.store.update('serial', { statusText: 'Connected', statusTone: 'ok', connected: true });
    });

    sock.addEventListener('message', ev => {
      if (this.ws !== sock) return;
      if (ev.data instanceof ArrayBuffer) {
        this.feedIncoming(new Uint8Array(ev.data));
      }
    });

    sock.addEventListener('close', () => {
      if (this.ws !== sock) return;
      this.ws = null;
      this.store.update('serial', { statusText: 'Disconnected', statusTone: '', connected: false });
    });

    sock.addEventListener('error', () => {
      if (this.ws !== sock) return;
      this.store.update('serial', { statusText: 'Error', statusTone: 'bad' });
    });
  }

  disconnect() {
    const sock = this.ws;
    this.ws = null;
    if (sock) {
      try { sock.close(); } catch (_) {}
    }
    this.store.update('serial', { statusText: 'Disconnected', statusTone: '', connected: false });
  }

  toggle() {
    if (this.isActive()) this.disconnect();
    else this.connect();
  }

  feedIncoming(bytesOrStr) {
    const bridge = this.getBridge();
    if (!bridge) return;
    const { ok, reply } = bridge.vt.feed(bytesOrStr);
    if (!ok) return;
    if (reply && reply.length) {
      this.sendBytes(reply);
    }
    if (typeof this.onVtDirty === 'function') this.onVtDirty();
  }

  sendBytes(bytes) {
    const bridge = this.getBridge();
    if (!bridge || !bytes || !bytes.length || !this.isOpen()) return;
    const frame = bridge.serial.encodeTx(bytes);
    if (frame) this.ws.send(frame);
  }

  sendText(text) {
    const bridge = this.getBridge();
    if (!bridge || !text || !this.isOpen()) return;
    const frame = bridge.serial.encodeTx(text);
    if (frame) this.ws.send(frame);
  }

  close() {
    this.disconnect();
  }
}

class MediaTransport {
  constructor({ store, getBridge, onMediaChanged }) {
    this.store = store;
    this.getBridge = getBridge;
    this.onMediaChanged = onMediaChanged;
    this.ws = null;
    this.file = null;
    this.fileKey = '';
    this.token = null;
    this.reads = 0;
    this.sessionGen = 0;
  }

  isActive() {
    return Boolean(this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING));
  }

  _fileSignature(file) {
    return `${file.name}:${file.size}:${file.lastModified}`;
  }

  stop(opts) {
    const notifyServer = !opts || opts.notifyServer !== false;
    const clearToken = !opts || opts.clearToken !== false;
    const refresh = !opts || opts.refresh !== false;
    this.sessionGen++;
    const bridge = this.getBridge();
    const sock = this.ws;
    this.ws = null;
    if (sock) {
      if (notifyServer && bridge && sock.readyState === WebSocket.OPEN) {
        try {
          const detach = bridge.media.encodeDetach();
          if (detach) sock.send(detach);
        } catch (_) {}
      }
      try { sock.close(); } catch (_) {}
    }
    this.file = null;
    if (clearToken) {
      this.fileKey = '';
      this.token = null;
    }
    this.reads = 0;
    this.store.update('media', {
      active: false,
      connecting: false,
      pillText: 'Idle',
      pillTone: '',
      reads: 0,
    });
    if (refresh && typeof this.onMediaChanged === 'function') this.onMediaChanged();
  }

  start(file, cdrom) {
    const bridge = this.getBridge();
    if (!bridge) return;
    if (!file) {
      this.store.update('media', { noteText: 'Choose a local .iso or .img file first.', noteTone: 'warn' });
      return;
    }

    const sig = this._fileSignature(file);
    const sameFile = Boolean(this.token && this.fileKey === sig);
    if (this.ws) {
      // Preserve token across reconnects for the same file (firmware 15s grace window).
      this.stop({ notifyServer: !sameFile, clearToken: !sameFile, refresh: false });
    }

    if (!sameFile) {
      this.token = new Uint8Array(16);
      crypto.getRandomValues(this.token);
      this.fileKey = sig;
    }

    this.file = file;
    this.reads = 0;
    const gen = ++this.sessionGen;
    let gotTerminalState = false;

    this.store.update('media', {
      active: false,
      connecting: true,
      pillText: 'Connecting...',
      pillTone: 'warn',
      reads: 0,
    });

    const sock = new WebSocket(buildWsUrl('/ws/media'));
    sock.binaryType = 'arraybuffer';
    this.ws = sock;

    sock.addEventListener('open', () => {
      if (gen !== this.sessionGen || this.ws !== sock) return;
      const attach = bridge.media.encodeAttach(cdrom, file.size, this.token, file.name);
      if (!attach) {
        this.store.update('media', {
          noteText: 'Failed to encode browser media attach frame.',
          noteTone: 'bad',
        });
        this.stop({ notifyServer: false, clearToken: true, refresh: false });
        return;
      }
      sock.send(attach);
    });

    sock.addEventListener('message', async ev => {
      if (gen !== this.sessionGen || this.ws !== sock) return;
      if (!(ev.data instanceof ArrayBuffer)) return;
      const raw = new Uint8Array(ev.data);
      if (raw.length < 1) return;
      const msg = bridge.media.decode(raw);
      if (!msg) return;

      if (msg.op === KVM_PROTO.MWS_OP_STATE) {
        if (msg.state === KVM_PROTO.MWS_ST_SERVING) {
          this.store.update('media', {
            active: true,
            connecting: false,
            pillText: `Serving (${bridge.format.bytes(file.size)})`,
            pillTone: 'ok',
          });
          if (typeof this.onMediaChanged === 'function') this.onMediaChanged();
        } else {
          gotTerminalState = true;
          const label = bridge.media.stateLabel(msg.state);
          this.store.update('media', {
            active: false,
            connecting: false,
            pillText: label,
            pillTone: 'warn',
            noteText: `Browser media stopped: ${label}`,
            noteTone: 'warn',
          });
          this.fileKey = '';
          this.token = null;
          this.file = null;
          if (this.ws === sock) {
            this.ws = null;
            try { sock.close(); } catch (_) {}
          }
        }
        return;
      }

      if (msg.op === KVM_PROTO.MWS_OP_READ && this.file) {
        const id = msg.id;
        const offset = msg.offset;
        const length = msg.length;
        if (!bridge.media.readValid(this.file.size, offset, length)) {
          const fail = bridge.media.encodeFailed(id);
          if (fail && sock.readyState === WebSocket.OPEN) sock.send(fail);
          return;
        }
        const offNum = Number(offset);
        try {
          const ab = await this.file.slice(offNum, offNum + length).arrayBuffer();
          if (gen !== this.sessionGen || this.ws !== sock || sock.readyState !== WebSocket.OPEN) {
            return;
          }
          const frame = bridge.media.encodeDataFrame(id, ab);
          if (frame) sock.send(frame);
          this.reads++;
          if ((this.reads & 15) === 1) {
            this.store.update('media', {
              reads: this.reads,
              pillText: `Serving (${this.reads} reads)`,
              pillTone: 'ok',
            });
          }
        } catch (_) {
          if (gen !== this.sessionGen || this.ws !== sock || sock.readyState !== WebSocket.OPEN) {
            return;
          }
          const fail = bridge.media.encodeFailed(id);
          if (fail) sock.send(fail);
        }
      }
    });

    sock.addEventListener('close', () => {
      if (this.ws !== sock) return;
      this.ws = null;
      if (!gotTerminalState) {
        // Unexpected close: reset pill to 'Idle' while retaining token for 15s grace reconnect on same file.
        this.store.update('media', {
          active: false,
          connecting: false,
          pillText: 'Idle',
          pillTone: '',
        });
      } else {
        this.store.update('media', { active: false, connecting: false });
      }
    });

    sock.addEventListener('error', () => {
      if (this.ws !== sock) return;
      this.store.update('media', { pillText: 'Error', pillTone: 'bad' });
    });
  }

  close() {
    this.stop({ notifyServer: true, clearToken: true, refresh: false });
  }
}
