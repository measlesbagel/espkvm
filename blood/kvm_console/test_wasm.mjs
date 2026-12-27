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

assert((e.kvm_ui_abi_version() >>> 0) === 5, 'abi_version');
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

assert(e.kvm_ui_vnc_password_valid(vbuf, writeStr('secret12', vbuf)) === 1, 'vnc pass valid');
assert(e.kvm_ui_vnc_password_valid(vbuf, writeStr('123456789', vbuf)) === 0, 'vnc pass too long');

// v4 shared firmware validators (OIDC HTTPS origin, URL redaction, AWG range, RFC 6238 TOTP)
assert((e.kvm_ui_oidc_https_origin_len(vbuf, writeStr('https://idp.example.com/auth', vbuf)) >>> 0) === 23, 'oidc https origin');
assert((e.kvm_ui_oidc_https_origin_len(vbuf, writeStr('http://idp.example.com', vbuf)) >>> 0) === 0, 'oidc http rejected');

const urlOut = e.blood_alloc(64, 8) >>> 0;
const shownN = e.kvm_ui_url_media_shown(vbuf, writeStr('https://bob:secret@nas.lan/a.iso?tok=1', vbuf), urlOut, 64) >>> 0;
const shownStr = new TextDecoder().decode(memU8().subarray(urlOut, urlOut + shownN));
assert(shownStr === 'https://nas.lan/a.iso', `url_media_shown got ${shownStr}`);
e.blood_free(urlOut, 64);

assert(e.kvm_ui_awg_parse_range(vbuf, writeStr('1000-2000', vbuf), vfields, 2) === 1, 'awg range valid');
assert((memI32()[vfields >> 2] >>> 0) === 1000 && (memI32()[(vfields >> 2) + 1] >>> 0) === 2000, 'awg range bounds');
assert(e.kvm_ui_awg_parse_range(vbuf, writeStr('2000-1000', vbuf), vfields, 2) === 0, 'awg reversed rejected');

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

e.blood_free(vbuf, 64);

e.blood_free(scratch, 64);

console.log(`PASS kvm_console.wasm (${bytes.byteLength} B raw, 1024 USB + /ws HID + /video H.264 + v5 validators)`);
