// SPDX-FileCopyrightText: 2026 ESP-KVM contributors
// SPDX-License-Identifier: Apache-2.0
//
// Smoke-tests the compiled Blood wasm32-unknown-unknown `kvm_console.wasm` module in Node.js.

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

assert((e.kvm_ui_abi_version() >>> 0) === 1, 'abi_version');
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

// Exhaustive check across all 512 masks x 2 USB speeds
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

console.log(`PASS kvm_console.wasm (${bytes.byteLength} B raw, 1024/1024 mask x speed cases)`);
