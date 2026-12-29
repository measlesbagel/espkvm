// SPDX-FileCopyrightText: 2026 ESP-KVM contributors
// SPDX-License-Identifier: Apache-2.0
//
// Smoke-tests the compiled Blood wasm32-unknown-unknown `kvm_console.wasm` module in Node.js:
// - USB DWC2 endpoint/FIFO budget and trim across all 1024 (mask x speed) cases
// - /ws binary HID encoders, D2C decoders, 6KRO keyboard state machine, and DOM code lookup

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const wasmPath = process.argv[2] || path.resolve(
  path.dirname(new URL(import.meta.url).pathname),
  '../../components/kvm_web/assets/next.wasm.gz'
);

let bytes = fs.readFileSync(wasmPath);
if (wasmPath.endsWith('.gz')) {
  bytes = zlib.gunzipSync(bytes);
}

const assert = (cond, msg) => {
  if (!cond) throw new Error('FAIL: ' + msg);
};

const mod = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(mod);
assert(imports.length === 0, `expected 0 host imports, got ${imports.length}`);

const inst = await WebAssembly.instantiate(mod, {});
const e = inst.exports;
if (typeof e.__wasm_call_ctors === 'function') e.__wasm_call_ctors();

assert((e.kvm_ui_abi_version() >>> 0) === 7, 'abi_version');
assert((e.kvm_ui_usb_fn_count() >>> 0) === 9, 'fn_count');
assert(e.kvm_ui_usb_in_max() === 7, 'in_max');
assert(e.kvm_ui_usb_fifo_max_bytes() === 4096, 'fifo_max_bytes');
assert(e.kvm_ui_usb_fn_in_eps(8) === 2 && e.kvm_ui_usb_fn_out_eps(8) === 1, 'net eps');
assert(e.kvm_ui_usb_fn_in_eps(6) === 0 && e.kvm_ui_usb_fn_out_eps(6) === 1, 'speaker eps');

// Keyboard (0) + Pointer (1) = mask 3
assert(e.kvm_ui_usb_in_used(3, 1) === 2, 'hid in_used');
assert(e.kvm_ui_usb_fifo_bytes(3, 1) === 640, 'hid fifo_bytes');
assert(e.kvm_ui_usb_fits(3, 1) === 1, 'hid fits');

// Toggle excludes conflicting mouse modes
assert((e.kvm_ui_usb_toggle_fn(3, 2) >>> 0) === 5, 'pointer -> rel_mouse');
assert((e.kvm_ui_usb_toggle_fn(5, 1) >>> 0) === 3, 'rel_mouse -> pointer');

// All 9 functions overflow IN endpoints (10 > 7) and trim cleanly
assert(e.kvm_ui_usb_in_used(511, 1) === 10, 'all in_used');
assert(e.kvm_ui_usb_fits(511, 1) === 0, 'all !fits');

// Exhaustive USB budget check across all 512 masks x 2 USB speeds
for (let m = 0; m < 512; m++) {
  for (const hs of [0, 1]) {
    const kept = e.kvm_ui_usb_trim_kept(m, hs) >>> 0;
    const dropped = e.kvm_ui_usb_trim_dropped(m, hs) >>> 0;
    assert((kept | dropped) === m && (kept & dropped) === 0, `partition m=${m} hs=${hs}`);
    assert(e.kvm_ui_usb_fits(kept, hs) === 1, `kept fits m=${m} hs=${hs}`);
    if (e.kvm_ui_usb_fits(m, hs) === 1) {
      assert(dropped === 0 && kept === m, `no trim when fits m=${m} hs=${hs}`);
    }
  }
}

// --- /ws protocol & HID input tests in WASM linear memory ---
const scratch = e.blood_alloc(64, 8) >>> 0;
const bufPtr = scratch;         // 16 B wire frame
const kbdPtr = scratch + 16;    // 7 B [mod, k0..k5]
const codePtr = scratch + 24;   // 24 B DOM KeyboardEvent.code
const fieldsPtr = scratch + 48; // 4 x i32 decoded fields

const memU8 = () => new Uint8Array(e.memory.buffer);
const memI32 = () => new Int32Array(e.memory.buffer);
const enc = new TextEncoder();

function lookupCode(name) {
  const b = enc.encode(name);
  memU8().set(b, codePtr);
  return e.kvm_ui_hid_usage_from_code(codePtr, b.length) & 0xff;
}

assert(lookupCode('KeyA') === 0x04, 'KeyA');
assert(lookupCode('Delete') === 0x4c, 'Delete');
assert(lookupCode('ControlLeft') === 0xe0, 'ControlLeft');
assert(lookupCode('AltLeft') === 0xe2, 'AltLeft');
assert(lookupCode('F12') === 0x45, 'F12');
assert(lookupCode('Unknown') === 0, 'Unknown');

// 6KRO Ctrl+Alt+Del -> encode WS_C2D_KEYBOARD
e.kvm_ui_kbd_clear(kbdPtr, 7);
assert(e.kvm_ui_kbd_apply(0xe0, 1, kbdPtr, 7) === 1, 'ctrl down');
assert(e.kvm_ui_kbd_apply(0xe2, 1, kbdPtr, 7) === 1, 'alt down');
assert(e.kvm_ui_kbd_apply(0x4c, 1, kbdPtr, 7) === 1, 'del down');
const kbdMod = memU8()[kbdPtr];
const nKbd = e.kvm_ui_ws_encode_keyboard(kbdMod, kbdPtr + 1, 6, bufPtr, 16) >>> 0;
assert(nKbd === 8, 'kbd len');
assert(memU8()[bufPtr] === 0x03 && memU8()[bufPtr + 1] === 0x05 && memU8()[bufPtr + 2] === 0x4c, 'kbd wire bytes');

// Absolute & relative mouse encoding
const absX = e.kvm_ui_abs_coord(960, 1920) & 0xffff;
assert(absX === 16384, 'abs_coord midpoint');
const nAbs = e.kvm_ui_ws_encode_mouse_abs(0x01, absX, 32767, -2, 1, bufPtr, 16) >>> 0;
assert(nAbs === 8 && memU8()[bufPtr] === 0x01 && memU8()[bufPtr + 1] === 0x01, 'mouse abs wire');
assert(memU8()[bufPtr + 2] === 0x00 && memU8()[bufPtr + 3] === 0x40, 'mouse abs x=16384');
assert(memU8()[bufPtr + 6] === 0xfe && memU8()[bufPtr + 7] === 0x01, 'mouse abs wheel/pan');

const nRel = e.kvm_ui_ws_encode_mouse_rel(0x02, -5, 12, 0, 0, bufPtr, 16) >>> 0;
assert(nRel === 8 && memU8()[bufPtr] === 0x02 && memU8()[bufPtr + 2] === 0xfb && memU8()[bufPtr + 3] === 0xff, 'mouse rel wire');

// Simple 1-byte ops
assert((e.kvm_ui_ws_encode_ping(bufPtr, 16) >>> 0) === 1 && memU8()[bufPtr] === 0x06, 'ping wire');
assert((e.kvm_ui_ws_encode_takeover(bufPtr, 16) >>> 0) === 1 && memU8()[bufPtr] === 0x07, 'takeover wire');
assert((e.kvm_ui_ws_encode_release_all(bufPtr, 16) >>> 0) === 1 && memU8()[bufPtr] === 0x05, 'release_all wire');

// D2C decoding (STATUS, CONTROL, PONG, UPDATE)
memU8().set([0x81, 0x03, 0x02], bufPtr);
assert((e.kvm_ui_ws_decode_d2c(bufPtr, 3, fieldsPtr, 4) & 0xff) === 0x81, 'decode status');
assert(memI32()[fieldsPtr >> 2] === 3 && memI32()[(fieldsPtr >> 2) + 1] === 2, 'status fields');

memU8().set([0x83, 0x01], bufPtr);
assert((e.kvm_ui_ws_decode_d2c(bufPtr, 2, fieldsPtr, 4) & 0xff) === 0x83, 'decode control');
assert(memI32()[fieldsPtr >> 2] === 1, 'control state=CTRL_YOU');

memU8().set([0x82], bufPtr);
assert((e.kvm_ui_ws_decode_d2c(bufPtr, 1, fieldsPtr, 4) & 0xff) === 0x82, 'decode pong');

// /video header decoding & H.264 Annex-B SPS/IDR scanning
const vbuf = e.blood_alloc(64, 8) >>> 0;
const vfields = vbuf + 32;
// magic 'K' (0x4b), type=2 (H264), 1920x1080, seq=42, pts=1000
memU8().set([0x4b, 2, 0x80, 0x07, 0x38, 0x04, 42, 0, 0, 0, 0xe8, 0x03], vbuf);
assert(e.kvm_ui_video_decode_hdr(vbuf, 12, vfields, 5) === 1, 'video hdr decode');
assert(memI32()[vfields >> 2] === 2 && memI32()[(vfields >> 2) + 1] === 1920 && memI32()[(vfields >> 2) + 2] === 1080, 'video hdr wxh');
assert(memI32()[(vfields >> 2) + 3] === 42 && memI32()[(vfields >> 2) + 4] === 1000, 'video hdr seq/pts');

assert((e.kvm_ui_video_encode_ack(bufPtr, 16) >>> 0) === 1 && memU8()[bufPtr] === 0x09, 'video ack wire');

const idr = [0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x28, 0, 0, 0, 1, 0x68, 0xce, 0, 0, 1, 0x65];
memU8().set(idr, vbuf);
assert(e.kvm_ui_h264_is_keyframe(vbuf, idr.length) === 1, 'h264 idr detected');
assert((e.kvm_ui_h264_sps_avc1(vbuf, idr.length) >>> 0) === 0x42e028, 'h264 sps avc1');

// Shared firmware validators (cron, chord, ducky, ascii HID, VNC password)
const writeStr = (s, ptr) => {
  const b = enc.encode(s);
  memU8().set(b, ptr);
  return b.length;
};
assert(e.kvm_ui_cron_validate(vbuf, writeStr('*/15 9-17 * * 1-5', vbuf)) === 0, 'cron valid');
assert(e.kvm_ui_cron_validate(vbuf, writeStr('60 * * * *', vbuf)) === 3, 'cron bad min');

assert(e.kvm_ui_rb_parse_chord(vbuf, writeStr('Ctrl+Alt+Del', vbuf), vfields, 2) === 0, 'chord valid');
assert(memU8()[vfields] === 0x05 && memU8()[vfields + 1] === 0x4c, 'chord ctrl+alt+del');
assert(e.kvm_ui_rb_parse_chord(vbuf, writeStr('ctrl+bogus', vbuf), vfields, 2) === 3, 'chord bad key');

assert(e.kvm_ui_rb_is_ducky(vbuf, writeStr('REM hi\nGUI r\n', vbuf)) === 1, 'ducky true');
assert(e.kvm_ui_rb_is_ducky(vbuf, writeStr('key ctrl+c\n', vbuf)) === 0, 'ducky false');

assert(e.kvm_ui_hid_ascii_usage(65, vfields, 2) === 1 && memU8()[vfields] === 0x04 && memU8()[vfields + 1] === 1, 'ascii A');
assert(e.kvm_ui_hid_ascii_usage(13, vfields, 2) === 0, 'ascii CR rejected');

// v4 shared firmware validators (OIDC HTTPS origin, URL redaction, RFC 6238 TOTP)
assert((e.kvm_ui_oidc_https_origin_len(vbuf, writeStr('https://idp.example.com/auth', vbuf)) >>> 0) === 23, 'oidc https origin');
assert((e.kvm_ui_oidc_https_origin_len(vbuf, writeStr('http://idp.example.com', vbuf)) >>> 0) === 0, 'oidc http rejected');

const urlOut = e.blood_alloc(64, 8) >>> 0;
const shownN = e.kvm_ui_url_media_shown(vbuf, writeStr('https://bob:secret@nas.lan/a.iso?tok=1', vbuf), urlOut, 64) >>> 0;
const shownStr = new TextDecoder().decode(memU8().subarray(urlOut, urlOut + shownN));
assert(shownStr === 'https://nas.lan/a.iso', `url_media_shown got ${shownStr}`);
e.blood_free(urlOut, 64);

assert((e.kvm_ui_totp_code(vbuf, writeStr('12345678901234567890', vbuf), 59n, 6) >>> 0) === 287082, 'totp rfc6238 t=59');

// v5 shared firmware validators (pin conflict, storage filename guard, 2FA recovery normalize)
assert((e.kvm_ui_pin_bus_role(vbuf, writeStr('disp_sda', vbuf)) & 0xff) === 1, 'pin role disp_sda');
assert((e.kvm_ui_pin_bus_role(vbuf, writeStr('rtc_sda', vbuf)) & 0xff) === 2, 'pin role rtc_sda');
assert(e.kvm_ui_storage_image_name_ok(vbuf, writeStr('debian.iso', vbuf)) === 1, 'storage img ok');
assert(e.kvm_ui_storage_image_name_ok(vbuf, writeStr('../bad.iso', vbuf)) === 0, 'storage img trav rejected');
assert(e.kvm_ui_auth_rc_normalize(vbuf, writeStr('ab23-cd45', vbuf), vfields, 9) === 1, 'rc normalize ok');
assert(e.kvm_ui_hostname_ok(vbuf, writeStr('albipes-kvm', vbuf)) === 1, 'hostname ok');
assert(e.kvm_ui_hostname_ok(vbuf, writeStr('-bad.host', vbuf)) === 0, 'hostname bad');

const gpiosPtr = e.blood_alloc(16, 4) >>> 0;
const flagsPtr = e.blood_alloc(8, 1) >>> 0;
memI32()[gpiosPtr >> 2] = 7;
memI32()[(gpiosPtr >> 2) + 1] = 7;
memU8()[flagsPtr] = 0;     // existing
memU8()[flagsPtr + 1] = 1; // changing
assert((e.kvm_ui_pin_conflict(gpiosPtr, 2, flagsPtr, 2, vfields, 2) & 0xff) === 2, 'pin clash detected');
assert(memI32()[vfields >> 2] === 1 && memI32()[(vfields >> 2) + 1] === 0, 'pin clash indices');
e.blood_free(gpiosPtr, 16);
e.blood_free(flagsPtr, 8);

// v6 VT500/xterm terminal emulator (upstream Blood pkg/vt + std.hot handle)
const vtH = e.kvm_ui_vt_new(24, 80);
assert(vtH !== 0n, 'vt_new handle');
const vtIn = e.blood_alloc(256, 8) >>> 0;
const vtOut = e.blood_alloc(8192, 8) >>> 0;
const vtMeta = e.blood_alloc(32, 4) >>> 0;

const feedStr = (s) => {
  const b = enc.encode(s);
  memU8().set(b, vtIn);
  return e.kvm_ui_vt_feed(vtH, vtIn, b.length) === 1;
};

assert(feedStr('\x1b[32;1mREADY\x1b[0m <a&b>\r\nnext'), 'vt feed ansi');
assert(e.kvm_ui_vt_meta(vtH, vtMeta, 8) === 1, 'vt meta');
const m0 = () => new Uint32Array(e.memory.buffer, vtMeta, 8);
assert(m0()[0] === 24 && m0()[1] === 80 && m0()[2] === 1 && m0()[3] === 4 && m0()[4] === 1 && m0()[5] === 0, 'vt cursor/size');

const htmlLen = e.kvm_ui_vt_render_html(vtH, 100, vtOut, 8192) >>> 0;
assert(htmlLen > 40 && htmlLen <= 8192, `vt html len=${htmlLen}`);
const htmlStr = new TextDecoder().decode(memU8().subarray(vtOut, vtOut + htmlLen));
assert(htmlStr.includes('vt-screen') && htmlStr.includes('READY') && htmlStr.includes('&lt;a&amp;b&gt;') && htmlStr.includes('next'), 'vt html content');

// Key encoding: Up arrow in normal mode vs DECCKM app-cursor mode, Ctrl+C, bracketed paste, DSR reply
let kn = e.kvm_ui_vt_encode_key(vtH, 9, 0, 0, vtOut, 64) >>> 0;
assert(kn === 3 && memU8()[vtOut] === 27 && memU8()[vtOut + 1] === 91 && memU8()[vtOut + 2] === 65, 'vt up normal');
kn = e.kvm_ui_vt_encode_key(vtH, 0, 99, 4, vtOut, 64) >>> 0;
assert(kn === 1 && memU8()[vtOut] === 3, 'vt ctrl+c');

// v7 DOM key encoding directly via UTF-8 key string
kn = e.kvm_ui_vt_encode_dom_key(vtH, vtIn, writeStr('ArrowUp', vtIn), 0, vtOut, 64) >>> 0;
assert(kn === 3 && memU8()[vtOut] === 27 && memU8()[vtOut + 1] === 91 && memU8()[vtOut + 2] === 65, 'vt dom ArrowUp');
kn = e.kvm_ui_vt_encode_dom_key(vtH, vtIn, writeStr('F12', vtIn), 0, vtOut, 64) >>> 0;
assert(kn > 0 && memU8()[vtOut] === 27, 'vt dom F12');
assert((e.kvm_ui_vt_encode_dom_key(vtH, vtIn, writeStr('Shift', vtIn), 0, vtOut, 64) >>> 0) === 0, 'vt dom Shift ignored');

assert(feedStr('\x1b[?1h\x1b[?1049h\x1b[?2004h\x1b[6n'), 'vt modes+cpr');
assert(e.kvm_ui_vt_meta(vtH, vtMeta, 8) === 1, 'vt meta alt');
assert(m0()[5] === 1 && m0()[7] === 1, 'vt alt+bracketed');
kn = e.kvm_ui_vt_encode_key(vtH, 9, 0, 0, vtOut, 64) >>> 0;
assert(kn === 3 && memU8()[vtOut] === 27 && memU8()[vtOut + 1] === 79 && memU8()[vtOut + 2] === 65, 'vt up app_cursor');

const pn = e.kvm_ui_vt_encode_paste(vtH, vtIn, writeStr('abc', vtIn), vtOut, 64) >>> 0;
assert(new TextDecoder().decode(memU8().subarray(vtOut, vtOut + pn)) === '\x1b[200~abc\x1b[201~', 'vt bracketed paste');

const rn = e.kvm_ui_vt_drain_reply(vtH, vtOut, 64) >>> 0;
const cpr = new TextDecoder().decode(memU8().subarray(vtOut, vtOut + rn));
assert(cpr.startsWith('\x1b[') && cpr.endsWith('R'), `vt cpr reply got ${JSON.stringify(cpr)}`);

assert(e.kvm_ui_vt_resize(vtH, 30, 100) === 1 && e.kvm_ui_vt_meta(vtH, vtMeta, 8) === 1 && m0()[0] === 30 && m0()[1] === 100, 'vt resize');
assert(e.kvm_ui_vt_reset(vtH) === 1 && e.kvm_ui_vt_meta(vtH, vtMeta, 8) === 1 && m0()[5] === 0, 'vt reset');
assert(e.kvm_ui_vt_free(vtH) === 1 && e.kvm_ui_vt_free(vtH) === 0, 'vt free once');

// v7 /ws/media, /serial, /video seq/avc1, paste UTF-8, formatters, settings policy
const dec = new TextDecoder();
const readStr = (ptr, n) => dec.decode(memU8().subarray(ptr, ptr + n));
const tokPtr = e.blood_alloc(16, 1) >>> 0;
memU8().set([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16], tokPtr);
const an = e.kvm_ui_media_encode_attach(1, 734003200n, tokPtr, 16, vtIn, writeStr('debian.iso', vtIn), vtOut, 128) >>> 0;
assert(an === 36 && memU8()[vtOut] === 0x01 && memU8()[vtOut + 1] === 1 && readStr(vtOut + 26, 10) === 'debian.iso', 'media attach');
e.blood_free(tokPtr, 16);

assert((e.kvm_ui_media_encode_data_hdr(42, vtOut, 16) >>> 0) === 5 && memU8()[vtOut] === 0x02 && memU8()[vtOut + 1] === 42, 'media data hdr');
assert((e.kvm_ui_media_encode_failed(9, vtOut, 16) >>> 0) === 5 && memU8()[vtOut] === 0x03 && memU8()[vtOut + 1] === 9, 'media failed');
assert((e.kvm_ui_media_encode_detach(vtOut, 16) >>> 0) === 1 && memU8()[vtOut] === 0x04, 'media detach');

const mOut64 = e.blood_alloc(24, 8) >>> 0;
memU8().set([0x81, 7, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0], vtIn);
assert((e.kvm_ui_media_decode(vtIn, 17, mOut64, 3) & 0xff) === 0x81, 'media decode read');
const u64v = new BigUint64Array(e.memory.buffer, mOut64, 3);
assert(u64v[0] === 7n && u64v[1] === 4096n && u64v[2] === 65536n, 'media read fields');
assert(e.kvm_ui_media_read_valid(100000n, 4096n, 65536) === 1, 'media read valid');
assert(e.kvm_ui_media_read_valid(100000n, 50000n, 65536) === 0, 'media read oob');
e.blood_free(mOut64, 24);

assert(readStr(vtOut, e.kvm_ui_media_state_label(4, vtOut, 64) >>> 0) === 'Ejected', 'media state label');
assert((e.kvm_ui_serial_encode_sub(vtOut, 16) >>> 0) === 1 && memU8()[vtOut] === 0x01, 'serial sub');
assert((e.kvm_ui_serial_encode_tx(vtIn, writeStr('ok', vtIn), vtOut, 16) >>> 0) === 3 && memU8()[vtOut] === 0x02, 'serial tx');
assert((e.kvm_ui_video_encode_sub_picture(vtOut, 16) >>> 0) === 1 && memU8()[vtOut] === 0x01, 'video sub pic');
assert((e.kvm_ui_video_step_seq(1, 0xffffffff, 0) & 0xff) === 0, 'video seq wrap ok');
assert((e.kvm_ui_video_step_seq(1, 0, 2) & 0xff) === 1, 'video seq gap from 0');
assert(readStr(vtOut, e.kvm_ui_h264_fmt_avc1(0x42e028, vtOut, 16) >>> 0) === 'avc1.42e028', 'avc1 fmt');
assert(readStr(vtOut, e.kvm_ui_h264_fmt_avc1(0, vtOut, 16) >>> 0) === 'avc1.42e01f', 'avc1 fallback');
assert(readStr(vtOut, e.kvm_ui_update_phase_label(1, vtOut, 32) >>> 0) === 'Verifying', 'update phase label');
assert(readStr(vtOut, e.kvm_ui_control_label(1, vtOut, 32) >>> 0) === 'Control: you', 'control label');
assert(readStr(vtOut, e.kvm_ui_usb_fn_label(4, vtOut, 32) >>> 0) === 'Mass Storage', 'usb fn label');
assert((e.kvm_ui_hid_validate_ascii_text(vtIn, writeStr('a\u{1F680}b', vtIn)) >>> 0) === 1, 'paste emoji counts 1');
assert(readStr(vtOut, e.kvm_ui_fmt_bytes(1536n, vtOut, 32) >>> 0) === '1.5 KiB', 'fmt bytes');
assert(readStr(vtOut, e.kvm_ui_fmt_duration(3660, vtOut, 32) >>> 0) === '1h 1m', 'fmt duration');
assert(e.kvm_ui_cfg_show_if_matches(2, 2, 0) === 1 && e.kvm_ui_cfg_show_if_matches(2, 2, 2) === 0, 'cfg showIf');
assert(e.kvm_ui_cfg_int_in_range(50, 0, 10, 100) === 1, 'cfg int range');

e.blood_free(vtIn, 256);
e.blood_free(vtOut, 8192);
e.blood_free(vtMeta, 32);

e.blood_free(vbuf, 64);

e.blood_free(scratch, 64);

console.log(`PASS kvm_console.wasm (${bytes.byteLength} B raw, ABI v7: 1024 USB + /ws HID + /video H.264 + /ws/media + /serial + VT100)`);
