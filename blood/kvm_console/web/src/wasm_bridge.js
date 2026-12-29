// SPDX-FileCopyrightText: 2026 ESP-KVM contributors
// SPDX-License-Identifier: Apache-2.0

// Single gateway to Blood WASM linear memory, allocations, and UTF-8 codecs.
// No other client module touches `wasm.memory`, `blood_alloc`, `blood_free`,
// `TextEncoder`, or `TextDecoder`.

const KVM_PROTO = Object.freeze({
  WS_D2C_STATUS: 0x81,
  WS_D2C_PONG: 0x82,
  WS_D2C_CONTROL: 0x83,
  WS_D2C_UPDATE: 0x84,
  WS_D2C_VIDEO_ACKS: 0x85,
  CTRL_HELD_OTHER: 0,
  CTRL_YOU: 1,
  CTRL_FREE: 2,
  CTRL_VIEW_ONLY: 3,
  VIDEO_TYPE_JPEG: 1,
  VIDEO_TYPE_H264: 2,
  VIDEO_SEQ_OK: 0,
  VIDEO_SEQ_GAP: 1,
  VIDEO_SEQ_DUP: 2,
  MWS_OP_READ: 0x81,
  MWS_OP_STATE: 0x82,
  MWS_ST_SERVING: 0,
  CFG_SHOW_IN: 1,
  CFG_SHOW_NE: 2,
  CFG_NET_RESULT: 1,
  CFG_NET_WAS: 2,
  CFG_NET_TRIAL: 4,
  CFG_NET_OK: 0,
  CFG_NET_ERR_HELD: 1,
  CFG_NET_ERR_DEFAULT_BLOCKS: 2,
  CFG_NET_ERR_NET_BLOCKS: 3,
  CFG_AUTH_NET: 1,
  CFG_AUTH_TRIAL: 2,
  CFG_AUTH_LOGIN: 4,
});

async function createWasmBridgeFromBytes(bytes) {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const wasm = instance.exports;
  if (typeof wasm.__wasm_call_ctors === 'function') wasm.__wasm_call_ctors();

  const abi = wasm.kvm_ui_abi_version() >>> 0;
  if (abi < 7) {
    throw new Error(`Unsupported Blood WASM ABI v${abi} (expected >= 7)`);
  }

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const memU8 = () => new Uint8Array(wasm.memory.buffer);
  const memI32 = () => new Int32Array(wasm.memory.buffer);
  const memU32 = () => new Uint32Array(wasm.memory.buffer);
  const memU64 = () => new BigUint64Array(wasm.memory.buffer);

  function alloc(size, align) {
    const sz = Math.max(1, size | 0);
    const ptr = wasm.blood_alloc(sz, align) >>> 0;
    if (ptr === 0) {
      throw new Error(`WASM blood_alloc(${sz}, ${align}) returned 0`);
    }
    return { ptr, size: sz };
  }

  function freeBuf(buf) {
    if (buf && buf.ptr) {
      wasm.blood_free(buf.ptr, buf.size);
      buf.ptr = 0;
      buf.size = 0;
    }
  }

  function withTemp(size, align, fn) {
    const buf = alloc(size, align);
    try {
      return fn(buf.ptr, buf.size);
    } finally {
      freeBuf(buf);
    }
  }

  function withUtf8(str, fn) {
    const raw = enc.encode(str || '');
    if (raw.length === 0) return fn(scratch.ptr, 0);
    const buf = alloc(raw.length, 1);
    try {
      memU8().set(raw, buf.ptr);
      return fn(buf.ptr, raw.length);
    } finally {
      freeBuf(buf);
    }
  }

  function readLabel(outCap, writeFn) {
    return withTemp(outCap, 1, (ptr, cap) => {
      const n = writeFn(ptr, cap) >>> 0;
      const clamped = Math.min(n, cap);
      return dec.decode(memU8().subarray(ptr, ptr + clamped));
    });
  }

  // Persistent small scratch region (fixed offsets, zero per-frame allocs)
  // [0..16): wire frame / 12B video hdr
  // [16..24): 7B kbd state [mod, k0..k5]
  // [24..56): 32B out i32 fields (8 x i32)
  // [56..80): 24B out u64 fields (3 x u64, 8-byte aligned)
  // [80..336): 256B H.264 head / small scratch
  const scratch = alloc(384, 8);
  const BUF_OFF = 0;
  const KBD_OFF = 16;
  const FIELDS_OFF = 24;
  const U64_OFF = 56;
  const HEAD_OFF = 80;

  let disposed = false;
  let vtHandle = 0n;
  let vtHtmlBuf = null;
  let vtReplyBuf = null;
  let vtMetaBuf = null;
  let vtKeyOutBuf = null;

  wasm.kvm_ui_kbd_clear(scratch.ptr + KBD_OFF, 7);

  function copyFrame(nBytes) {
    const n = nBytes >>> 0;
    if (!n || n > 16) return null;
    return memU8().slice(scratch.ptr + BUF_OFF, scratch.ptr + BUF_OFF + n);
  }

  function ensureVtInit(rows, cols) {
    if (disposed || !wasm.kvm_ui_vt_new) return false;
    if (vtHandle !== 0n) return true;
    const h = wasm.kvm_ui_vt_new((rows || 24) >>> 0, (cols || 80) >>> 0);
    if (h === 0n) return false;
    try {
      vtHtmlBuf = alloc(16384, 8);
      vtReplyBuf = alloc(4096, 8);
      vtMetaBuf = alloc(32, 4);
      vtKeyOutBuf = alloc(128, 8);
      vtHandle = h;
      return true;
    } catch (_) {
      freeBuf(vtHtmlBuf); vtHtmlBuf = null;
      freeBuf(vtReplyBuf); vtReplyBuf = null;
      freeBuf(vtMetaBuf); vtMetaBuf = null;
      freeBuf(vtKeyOutBuf); vtKeyOutBuf = null;
      wasm.kvm_ui_vt_free(h);
      return false;
    }
  }

  function freeVt() {
    if (vtHandle !== 0n) {
      try { wasm.kvm_ui_vt_free(vtHandle); } catch (_) {}
      vtHandle = 0n;
    }
    freeBuf(vtHtmlBuf); vtHtmlBuf = null;
    freeBuf(vtReplyBuf); vtReplyBuf = null;
    freeBuf(vtMetaBuf); vtMetaBuf = null;
    freeBuf(vtKeyOutBuf); vtKeyOutBuf = null;
  }

  function vtDrainAllReplies() {
    if (vtHandle === 0n || !vtReplyBuf) return null;
    const chunks = [];
    let total = 0;
    for (let pass = 0; pass < 8; pass++) {
      const n = wasm.kvm_ui_vt_drain_reply(vtHandle, vtReplyBuf.ptr, vtReplyBuf.size) >>> 0;
      if (n === 0) break;
      const got = Math.min(n, vtReplyBuf.size);
      const copy = memU8().slice(vtReplyBuf.ptr, vtReplyBuf.ptr + got);
      chunks.push(copy);
      total += got;
      if (n > vtReplyBuf.size && vtReplyBuf.size < 65536) {
        const nextCap = Math.min(Math.max(n + 1024, vtReplyBuf.size * 2), 65536);
        try {
          const grown = alloc(nextCap, 8);
          freeBuf(vtReplyBuf);
          vtReplyBuf = grown;
        } catch (_) {}
      }
    }
    if (total === 0) return null;
    if (chunks.length === 1) return chunks[0];
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      merged.set(c, off);
      off += c.length;
    }
    return merged;
  }

  const wsFacade = {
    absCoord(pos, size) {
      return wasm.kvm_ui_abs_coord(pos | 0, size | 0) & 0xffff;
    },
    hidUsageFromCode(codeStr) {
      if (!codeStr) return 0;
      return withUtf8(codeStr, (ptr, len) => wasm.kvm_ui_hid_usage_from_code(ptr, len) & 0xff);
    },
    kbdClear() {
      wasm.kvm_ui_kbd_clear(scratch.ptr + KBD_OFF, 7);
    },
    kbdApply(usage, pressed) {
      return wasm.kvm_ui_kbd_apply(usage & 0xff, pressed ? 1 : 0, scratch.ptr + KBD_OFF, 7) !== 0;
    },
    kbdSetChord(mod, code) {
      const u8 = memU8();
      const base = scratch.ptr + KBD_OFF;
      u8[base] = mod & 0xff;
      for (let i = 1; i <= 6; i++) u8[base + i] = i === 1 ? (code & 0xff) : 0;
    },
    kbdSnapshot() {
      const u8 = memU8();
      const base = scratch.ptr + KBD_OFF;
      const mod = u8[base];
      let heldCount = 0;
      for (let i = 1; i <= 6; i++) {
        if (u8[base + i] !== 0) heldCount++;
      }
      return { mod, heldCount };
    },
    encodeMouseAbs(buttons, x, y, wheel, pan) {
      return copyFrame(
        wasm.kvm_ui_ws_encode_mouse_abs(
          buttons & 0x1f, x & 0xffff, y & 0xffff, wheel | 0, pan | 0,
          scratch.ptr + BUF_OFF, 16
        )
      );
    },
    encodeMouseRel(buttons, dx, dy, wheel, pan) {
      return copyFrame(
        wasm.kvm_ui_ws_encode_mouse_rel(
          buttons & 0x1f, dx | 0, dy | 0, wheel | 0, pan | 0,
          scratch.ptr + BUF_OFF, 16
        )
      );
    },
    encodeKeyboard() {
      const base = scratch.ptr + KBD_OFF;
      const mod = memU8()[base];
      return copyFrame(
        wasm.kvm_ui_ws_encode_keyboard(mod, base + 1, 6, scratch.ptr + BUF_OFF, 16)
      );
    },
    encodeConsumer(usage) {
      return copyFrame(
        wasm.kvm_ui_ws_encode_consumer(usage & 0xffff, scratch.ptr + BUF_OFF, 16)
      );
    },
    encodeReleaseAll() {
      return copyFrame(wasm.kvm_ui_ws_encode_release_all(scratch.ptr + BUF_OFF, 16));
    },
    encodePing() {
      return copyFrame(wasm.kvm_ui_ws_encode_ping(scratch.ptr + BUF_OFF, 16));
    },
    encodeTakeover() {
      return copyFrame(wasm.kvm_ui_ws_encode_takeover(scratch.ptr + BUF_OFF, 16));
    },
    decodeD2c(bytes) {
      if (!bytes || bytes.length === 0 || bytes.length > 16) return null;
      memU8().set(bytes, scratch.ptr + BUF_OFF);
      const op = wasm.kvm_ui_ws_decode_d2c(
        scratch.ptr + BUF_OFF, bytes.length, scratch.ptr + FIELDS_OFF, 4
      ) & 0xff;
      if (op === 0) return null;
      const f = memI32();
      const base = (scratch.ptr + FIELDS_OFF) >> 2;
      if (op === KVM_PROTO.WS_D2C_STATUS) {
        return { op, flags: f[base], leds: f[base + 1] };
      }
      if (op === KVM_PROTO.WS_D2C_CONTROL) {
        return { op, state: f[base] };
      }
      if (op === KVM_PROTO.WS_D2C_UPDATE) {
        return { op, phase: f[base], percent: f[base + 1] };
      }
      return { op };
    },
    controlLabel(state) {
      return readLabel(48, (ptr, cap) => wasm.kvm_ui_control_label(state & 0xff, ptr, cap));
    },
    updatePhaseLabel(phase) {
      return readLabel(32, (ptr, cap) => wasm.kvm_ui_update_phase_label(phase & 0xff, ptr, cap));
    },
  };

  const videoFacade = {
    decodeHdr(bytes) {
      if (!bytes || bytes.length < 12) return null;
      memU8().set(bytes.subarray(0, 12), scratch.ptr + BUF_OFF);
      if (wasm.kvm_ui_video_decode_hdr(
        scratch.ptr + BUF_OFF, 12, scratch.ptr + FIELDS_OFF, 5
      ) === 0) {
        return null;
      }
      const f = memI32();
      const base = (scratch.ptr + FIELDS_OFF) >> 2;
      return {
        payloadType: f[base],
        width: f[base + 1],
        height: f[base + 2],
        seq: f[base + 3] >>> 0,
        ptsMs: f[base + 4] & 0xffff,
      };
    },
    encodeAck() {
      return copyFrame(wasm.kvm_ui_video_encode_ack(scratch.ptr + BUF_OFF, 16));
    },
    encodeSubPicture() {
      return copyFrame(wasm.kvm_ui_video_encode_sub_picture(scratch.ptr + BUF_OFF, 16));
    },
    stepSeq(hasLast, lastSeq, curSeq) {
      return wasm.kvm_ui_video_step_seq(hasLast ? 1 : 0, lastSeq >>> 0, curSeq >>> 0) & 0xff;
    },
    h264Inspect(payload) {
      if (!payload || !payload.length) return { isKey: false, avc1: 0 };
      const headLen = Math.min(256, payload.length);
      memU8().set(payload.subarray(0, headLen), scratch.ptr + HEAD_OFF);
      const isKey = wasm.kvm_ui_h264_is_keyframe(scratch.ptr + HEAD_OFF, headLen) !== 0;
      const avc1 = wasm.kvm_ui_h264_sps_avc1(scratch.ptr + HEAD_OFF, headLen) >>> 0;
      return { isKey, avc1 };
    },
    h264FmtAvc1(avc1) {
      return readLabel(16, (ptr, cap) => wasm.kvm_ui_h264_fmt_avc1(avc1 >>> 0, ptr, cap));
    },
  };

  const mediaFacade = {
    encodeAttach(cdrom, size, tokenU8, nameStr) {
      if (!tokenU8 || tokenU8.length !== 16) return null;
      const nameRaw = enc.encode(nameStr || '');
      const nameLen = Math.min(nameRaw.length, 63);
      const tokBuf = alloc(16, 1);
      const nameBuf = alloc(Math.max(1, nameLen), 1);
      const outBuf = alloc(26 + nameLen, 1);
      try {
        const u8 = memU8();
        u8.set(tokenU8, tokBuf.ptr);
        if (nameLen > 0) u8.set(nameRaw.subarray(0, nameLen), nameBuf.ptr);
        const n = wasm.kvm_ui_media_encode_attach(
          cdrom ? 1 : 0, BigInt(size),
          tokBuf.ptr, 16, nameBuf.ptr, nameLen, outBuf.ptr, outBuf.size
        ) >>> 0;
        if (n === 0 || n > outBuf.size) return null;
        return memU8().slice(outBuf.ptr, outBuf.ptr + n);
      } finally {
        freeBuf(outBuf);
        freeBuf(nameBuf);
        freeBuf(tokBuf);
      }
    },
    encodeDataHdr(id) {
      return copyFrame(wasm.kvm_ui_media_encode_data_hdr(id >>> 0, scratch.ptr + BUF_OFF, 16));
    },
    encodeDataFrame(id, payloadAb) {
      const hdr = mediaFacade.encodeDataHdr(id);
      if (!hdr) return null;
      const payload = payloadAb instanceof Uint8Array ? payloadAb : new Uint8Array(payloadAb);
      const frame = new Uint8Array(hdr.length + payload.length);
      frame.set(hdr, 0);
      frame.set(payload, hdr.length);
      return frame;
    },
    encodeFailed(id) {
      return copyFrame(wasm.kvm_ui_media_encode_failed(id >>> 0, scratch.ptr + BUF_OFF, 16));
    },
    encodeDetach() {
      return copyFrame(wasm.kvm_ui_media_encode_detach(scratch.ptr + BUF_OFF, 16));
    },
    decode(bytes) {
      if (!bytes || bytes.length < 1) return null;
      return withTemp(bytes.length, 1, (inPtr, inCap) => {
        memU8().set(bytes, inPtr);
        const op = wasm.kvm_ui_media_decode(
          inPtr, inCap, scratch.ptr + U64_OFF, 3
        ) & 0xff;
        if (op === 0) return null;
        const u64 = memU64();
        const base = (scratch.ptr + U64_OFF) >> 3;
        if (op === KVM_PROTO.MWS_OP_READ) {
          return {
            op,
            id: Number(u64[base]),
            offset: u64[base + 1],
            length: Number(u64[base + 2]),
          };
        }
        if (op === KVM_PROTO.MWS_OP_STATE) {
          return { op, state: Number(u64[base]) };
        }
        return null;
      });
    },
    readValid(fileSize, offset, length) {
      return wasm.kvm_ui_media_read_valid(
        BigInt(fileSize), BigInt(offset), length >>> 0
      ) !== 0;
    },
    stateLabel(state) {
      return readLabel(64, (ptr, cap) => wasm.kvm_ui_media_state_label(state & 0xff, ptr, cap));
    },
  };

  const serialFacade = {
    encodeSub() {
      return copyFrame(wasm.kvm_ui_serial_encode_sub(scratch.ptr + BUF_OFF, 16));
    },
    encodeTx(payloadOrStr) {
      const raw = typeof payloadOrStr === 'string'
        ? enc.encode(payloadOrStr)
        : (payloadOrStr instanceof Uint8Array ? payloadOrStr : null);
      if (!raw || raw.length === 0) return null;
      const inBuf = alloc(raw.length, 1);
      const outBuf = alloc(raw.length + 1, 1);
      try {
        memU8().set(raw, inBuf.ptr);
        const n = wasm.kvm_ui_serial_encode_tx(
          inBuf.ptr, raw.length, outBuf.ptr, outBuf.size
        ) >>> 0;
        if (n === 0 || n > outBuf.size) return null;
        return memU8().slice(outBuf.ptr, outBuf.ptr + n);
      } finally {
        freeBuf(outBuf);
        freeBuf(inBuf);
      }
    },
  };

  const vtFacade = {
    ensureInit: ensureVtInit,
    isReady: () => vtHandle !== 0n,
    free: freeVt,
    feed(bytesOrStr) {
      const raw = typeof bytesOrStr === 'string'
        ? enc.encode(bytesOrStr)
        : (bytesOrStr instanceof Uint8Array ? bytesOrStr : null);
      if (!raw || raw.length === 0) return { ok: false, reply: null };
      if (!ensureVtInit(24, 80)) return { ok: false, reply: null };
      let ok = false;
      withTemp(raw.length, 1, (inPtr, inLen) => {
        memU8().set(raw, inPtr);
        ok = wasm.kvm_ui_vt_feed(vtHandle, inPtr, inLen) !== 0;
      });
      const reply = vtDrainAllReplies();
      return { ok, reply };
    },
    renderHtml(maxScrollback) {
      if (vtHandle === 0n || !vtHtmlBuf) return '';
      const sb = (maxScrollback == null ? 300 : maxScrollback) >>> 0;
      let needed = wasm.kvm_ui_vt_render_html(vtHandle, sb, vtHtmlBuf.ptr, vtHtmlBuf.size) >>> 0;
      if (needed > vtHtmlBuf.size) {
        const nextCap = Math.min(Math.max(needed + 4096, vtHtmlBuf.size * 2), 1048576);
        try {
          const grown = alloc(nextCap, 8);
          freeBuf(vtHtmlBuf);
          vtHtmlBuf = grown;
          needed = wasm.kvm_ui_vt_render_html(vtHandle, sb, vtHtmlBuf.ptr, vtHtmlBuf.size) >>> 0;
        } catch (_) {}
      }
      const len = Math.min(needed, vtHtmlBuf.size);
      return dec.decode(memU8().subarray(vtHtmlBuf.ptr, vtHtmlBuf.ptr + len));
    },
    renderPlain(maxScrollback) {
      if (vtHandle === 0n || !vtHtmlBuf) return '';
      const sb = (maxScrollback == null ? 300 : maxScrollback) >>> 0;
      let needed = wasm.kvm_ui_vt_render_plain(vtHandle, sb, vtHtmlBuf.ptr, vtHtmlBuf.size) >>> 0;
      if (needed > vtHtmlBuf.size) {
        const nextCap = Math.min(Math.max(needed + 4096, vtHtmlBuf.size * 2), 1048576);
        try {
          const grown = alloc(nextCap, 8);
          freeBuf(vtHtmlBuf);
          vtHtmlBuf = grown;
          needed = wasm.kvm_ui_vt_render_plain(vtHandle, sb, vtHtmlBuf.ptr, vtHtmlBuf.size) >>> 0;
        } catch (_) {}
      }
      const len = Math.min(needed, vtHtmlBuf.size);
      return dec.decode(memU8().subarray(vtHtmlBuf.ptr, vtHtmlBuf.ptr + len));
    },
    meta() {
      if (vtHandle === 0n || !vtMetaBuf) return null;
      if (wasm.kvm_ui_vt_meta(vtHandle, vtMetaBuf.ptr, 8) === 0) return null;
      const m = memU32();
      const base = vtMetaBuf.ptr >> 2;
      return {
        rows: m[base],
        cols: m[base + 1],
        curRow: m[base + 2],
        curCol: m[base + 3],
        curVis: m[base + 4] !== 0,
        alt: m[base + 5] !== 0,
        scrollback: m[base + 6],
        bracketedPaste: m[base + 7] !== 0,
      };
    },
    resize(rows, cols) {
      if (!ensureVtInit(rows, cols)) return false;
      return wasm.kvm_ui_vt_resize(vtHandle, (rows || 24) >>> 0, (cols || 80) >>> 0) !== 0;
    },
    reset() {
      if (vtHandle === 0n) return false;
      return wasm.kvm_ui_vt_reset(vtHandle) !== 0;
    },
    clearScrollback() {
      if (vtHandle === 0n) return false;
      return wasm.kvm_ui_vt_clear_scrollback(vtHandle) !== 0;
    },
    encodeDomKey(keyStr, mods) {
      if (!keyStr || !ensureVtInit(24, 80) || !vtKeyOutBuf) return null;
      return withUtf8(keyStr, (kPtr, kLen) => {
        const n = wasm.kvm_ui_vt_encode_dom_key(
          vtHandle, kPtr, kLen, mods & 0x0f, vtKeyOutBuf.ptr, vtKeyOutBuf.size
        ) >>> 0;
        if (n === 0) return null;
        return memU8().slice(vtKeyOutBuf.ptr, vtKeyOutBuf.ptr + Math.min(n, vtKeyOutBuf.size));
      });
    },
    encodePaste(text) {
      if (!text || !ensureVtInit(24, 80)) return null;
      const raw = enc.encode(text);
      const inBuf = alloc(raw.length, 1);
      let outBuf = alloc(raw.length + 32, 1);
      try {
        memU8().set(raw, inBuf.ptr);
        let n = wasm.kvm_ui_vt_encode_paste(
          vtHandle, inBuf.ptr, raw.length, outBuf.ptr, outBuf.size
        ) >>> 0;
        if (n > outBuf.size) {
          const grown = alloc(n + 16, 1);
          freeBuf(outBuf);
          outBuf = grown;
          n = wasm.kvm_ui_vt_encode_paste(
            vtHandle, inBuf.ptr, raw.length, outBuf.ptr, outBuf.size
          ) >>> 0;
        }
        if (n === 0) return null;
        return memU8().slice(outBuf.ptr, outBuf.ptr + Math.min(n, outBuf.size));
      } finally {
        freeBuf(outBuf);
        freeBuf(inBuf);
      }
    },
  };

  const usbFacade = {
    fnCount: () => wasm.kvm_ui_usb_fn_count() >>> 0,
    inMax: () => wasm.kvm_ui_usb_in_max(),
    fifoMaxBytes: () => wasm.kvm_ui_usb_fifo_max_bytes(),
    fnInEps: fnId => wasm.kvm_ui_usb_fn_in_eps(fnId >>> 0),
    fnOutEps: fnId => wasm.kvm_ui_usb_fn_out_eps(fnId >>> 0),
    fnLabel: fnId => readLabel(32, (ptr, cap) => wasm.kvm_ui_usb_fn_label(fnId >>> 0, ptr, cap)),
    toggleFn: (mask, fnId) => wasm.kvm_ui_usb_toggle_fn(mask >>> 0, fnId >>> 0) >>> 0,
    inUsed: (mask, hs) => wasm.kvm_ui_usb_in_used(mask >>> 0, hs ? 1 : 0),
    fifoBytes: (mask, hs) => wasm.kvm_ui_usb_fifo_bytes(mask >>> 0, hs ? 1 : 0),
    fits: (mask, hs) => wasm.kvm_ui_usb_fits(mask >>> 0, hs ? 1 : 0) !== 0,
    trimKept: (mask, hs) => wasm.kvm_ui_usb_trim_kept(mask >>> 0, hs ? 1 : 0) >>> 0,
    trimDropped: (mask, hs) => wasm.kvm_ui_usb_trim_dropped(mask >>> 0, hs ? 1 : 0) >>> 0,
    fnsFromSettings: (legacy, pad, msc, serial, speaker, video, net, rel) =>
      wasm.kvm_ui_usb_fns_from_settings(
        legacy | 0, pad | 0, msc | 0, serial | 0, speaker | 0, video ? 1 : 0, net | 0, rel | 0
      ) >>> 0,
    pctOf: (used, maxVal) => wasm.kvm_ui_pct_of(used | 0, maxVal | 0),
    formatMaskNames(bitmask) {
      const count = usbFacade.fnCount();
      const names = [];
      for (let i = 0; i < count; i++) {
        if ((bitmask & (1 << i)) !== 0) {
          names.push(usbFacade.fnLabel(i) || ('Fn ' + i));
        }
      }
      return names.length ? names.join(', ') : 'none';
    },
  };

  const settingsFacade = {
    showIfMatches(val, visibleVal, flags) {
      return wasm.kvm_ui_cfg_show_if_matches(val | 0, visibleVal | 0, flags >>> 0) !== 0;
    },
    evalShowIf(showIf, getValueFn) {
      if (!showIf || !showIf.key) return true;
      const raw = getValueFn(showIf.key);
      if (raw === undefined || raw === null) return true;
      const val = typeof raw === 'boolean' ? (raw ? 1 : 0) : (Number(raw) | 0);
      if (Array.isArray(showIf.in)) {
        let mask = 0;
        for (const item of showIf.in) {
          const b = Number(item) | 0;
          if (b >= 0 && b < 31) mask |= (1 << b);
        }
        return settingsFacade.showIfMatches(val, mask, KVM_PROTO.CFG_SHOW_IN);
      }
      if (Array.isArray(showIf.notIn)) {
        let mask = 0;
        for (const item of showIf.notIn) {
          const b = Number(item) | 0;
          if (b >= 0 && b < 31) mask |= (1 << b);
        }
        return settingsFacade.showIfMatches(val, mask, KVM_PROTO.CFG_SHOW_IN | KVM_PROTO.CFG_SHOW_NE);
      }
      if (showIf.ne !== undefined) {
        return settingsFacade.showIfMatches(val, Number(showIf.ne) | 0, KVM_PROTO.CFG_SHOW_NE);
      }
      if (showIf.eq !== undefined) {
        return settingsFacade.showIfMatches(val, Number(showIf.eq) | 0, 0);
      }
      return true;
    },
    intInRange(val, isBool, minV, maxV) {
      return wasm.kvm_ui_cfg_int_in_range(val | 0, isBool ? 1 : 0, minV | 0, maxV | 0) !== 0;
    },
    usbNetVerdict(flags, legacy, pad) {
      return wasm.kvm_ui_cfg_usb_net_verdict(flags >>> 0, legacy | 0, pad | 0) >>> 0;
    },
    usbNetAuthOk(flags) {
      return wasm.kvm_ui_cfg_usb_net_auth_ok(flags >>> 0) !== 0;
    },
    pinBusRole(keyStr) {
      return withUtf8(keyStr, (ptr, len) => wasm.kvm_ui_pin_bus_role(ptr, len) & 0xff);
    },
    pinConflict(entries) {
      if (!entries || !entries.length) return { kind: 0, mineIdx: -1, theirsIdx: -1 };
      const n = Math.min(entries.length, 48);
      const gBuf = alloc(n * 4, 4);
      const fBuf = alloc(n, 1);
      const oBuf = alloc(8, 4);
      try {
        for (let i = 0; i < n; i++) {
          const ent = entries[i];
          const role = settingsFacade.pinBusRole(ent.key) & 0x07;
          let fl = role << 2;
          if (ent.dirty) fl |= 1;
          if (ent.fixed) fl |= 2;
          memI32()[(gBuf.ptr >> 2) + i] = ent.gpio | 0;
          memU8()[fBuf.ptr + i] = fl;
        }
        const kind = wasm.kvm_ui_pin_conflict(gBuf.ptr, n, fBuf.ptr, n, oBuf.ptr, 2) & 0xff;
        const i32 = memI32();
        return {
          kind,
          mineIdx: i32[oBuf.ptr >> 2],
          theirsIdx: i32[(oBuf.ptr >> 2) + 1],
        };
      } finally {
        freeBuf(oBuf);
        freeBuf(fBuf);
        freeBuf(gBuf);
      }
    },
  };

  const validateFacade = {
    pasteAsciiBadCount(text) {
      if (!text) return 0;
      return withUtf8(text, (ptr, len) => wasm.kvm_ui_hid_validate_ascii_text(ptr, len) >>> 0);
    },
    parseChord(chordStr) {
      return withUtf8(chordStr || '', (ptr, len) => {
        const rc = wasm.kvm_ui_rb_parse_chord(ptr, len, scratch.ptr + FIELDS_OFF, 2);
        const u8 = memU8();
        return {
          rc,
          mod: u8[scratch.ptr + FIELDS_OFF],
          code: u8[scratch.ptr + FIELDS_OFF + 1],
        };
      });
    },
    isDucky(src) {
      return withUtf8(src || '', (ptr, len) => wasm.kvm_ui_rb_is_ducky(ptr, len) !== 0);
    },
    cronValidate(spec) {
      const rc = withUtf8(spec || '', (ptr, len) => wasm.kvm_ui_cron_validate(ptr, len));
      const msg = readLabel(128, (ptr, cap) => wasm.kvm_ui_cron_err_msg(rc, ptr, cap));
      return { rc, msg };
    },
    oidcHttpsOriginLen(url) {
      return withUtf8(url || '', (ptr, len) => wasm.kvm_ui_oidc_https_origin_len(ptr, len) >>> 0);
    },
    redactMediaUrl(url) {
      if (!url) return '';
      return withUtf8(url, (inPtr, inLen) =>
        readLabel(256, (outPtr, outCap) => wasm.kvm_ui_url_media_shown(inPtr, inLen, outPtr, outCap))
      );
    },
    hostnameOk(host) {
      return withUtf8(host || '', (ptr, len) => wasm.kvm_ui_hostname_ok(ptr, len) !== 0);
    },
    storageImageNameOk(name) {
      return withUtf8(name || '', (ptr, len) => wasm.kvm_ui_storage_image_name_ok(ptr, len) !== 0);
    },
    authRcNormalize(src) {
      return withUtf8(src || '', (inPtr, inLen) =>
        withTemp(16, 1, (outPtr, outCap) => {
          const ok = wasm.kvm_ui_auth_rc_normalize(inPtr, inLen, outPtr, outCap) !== 0;
          if (!ok) return null;
          return dec.decode(memU8().subarray(outPtr, outPtr + 9));
        })
      );
    },
    totpCode(secret, unixSec, digits) {
      return withUtf8(secret || '', (ptr, len) =>
        wasm.kvm_ui_totp_code(ptr, len, BigInt(Math.floor(unixSec || 0)), (digits || 6) | 0) >>> 0
      );
    },
  };

  const formatFacade = {
    bytes(n) {
      const safe = BigInt(Math.max(0, Math.floor(Number(n) || 0)));
      return readLabel(32, (ptr, cap) => wasm.kvm_ui_fmt_bytes(safe, ptr, cap));
    },
    duration(secs) {
      const safe = Math.max(0, Math.floor(Number(secs) || 0)) >>> 0;
      return readLabel(32, (ptr, cap) => wasm.kvm_ui_fmt_duration(safe, ptr, cap));
    },
  };

  return {
    abi,
    byteLength: bytes.byteLength,
    ws: wsFacade,
    video: videoFacade,
    media: mediaFacade,
    serial: serialFacade,
    vt: vtFacade,
    usb: usbFacade,
    settings: settingsFacade,
    validate: validateFacade,
    format: formatFacade,
    dispose() {
      if (disposed) return;
      disposed = true;
      freeVt();
      freeBuf(scratch);
    },
  };
}

async function loadWasmBridge(url) {
  const resp = await fetch(url || '/app.wasm', { cache: 'no-cache' });
  if (!resp.ok) throw new Error('HTTP ' + resp.status);
  const bytes = await resp.arrayBuffer();
  return createWasmBridgeFromBytes(bytes);
}
