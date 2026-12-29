#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ESP-KVM contributors
// SPDX-License-Identifier: Apache-2.0
//
// Zero-dependency assembler for the ESP-KVM Blood WASM browser console.
// Combines index.html + styles.css + src/{wasm_bridge,store,api,transports,views}.js
// into a single self-contained HTML artifact and syntax-checks the inline JS.

import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const WEB_DIR = path.dirname(fileURLToPath(import.meta.url));
const CSS_MARKER = '/*__INLINE_CSS__*/';
const JS_MARKER = '/*__INLINE_JS__*/';
const JS_FILES = [
  'src/wasm_bridge.js',
  'src/store.js',
  'src/api.js',
  'src/transports.js',
  'src/views.js',
];

function assertAscii(label, text) {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code > 0x7f) {
      throw new Error(`Non-ASCII byte U+${code.toString(16).toUpperCase()} in ${label} at offset ${i}`);
    }
  }
}

export function assembleHtml(webDir = WEB_DIR) {
  const htmlPath = path.join(webDir, 'index.html');
  const cssPath = path.join(webDir, 'styles.css');

  const htmlTpl = fs.readFileSync(htmlPath, 'utf8');
  const css = fs.readFileSync(cssPath, 'utf8');
  assertAscii('index.html', htmlTpl);
  assertAscii('styles.css', css);

  if (!htmlTpl.includes(CSS_MARKER)) {
    throw new Error(`Missing ${CSS_MARKER} marker in index.html`);
  }
  if (!htmlTpl.includes(JS_MARKER)) {
    throw new Error(`Missing ${JS_MARKER} marker in index.html`);
  }

  const parts = [];
  for (const rel of JS_FILES) {
    const full = path.join(webDir, rel);
    const src = fs.readFileSync(full, 'utf8');
    assertAscii(rel, src);
    parts.push(`// --- ${rel} ---\n${src.trim()}\n`);
  }

  const wrappedJs = `(() => {\n'use strict';\n\n${parts.join('\n')}\n})();\n`;

  // Syntax-check concatenated inline JS before emitting HTML.
  new vm.Script(wrappedJs, { filename: 'next.inline.js' });

  const outHtml = htmlTpl
    .replace(CSS_MARKER, () => css.trim())
    .replace(JS_MARKER, () => wrappedJs.trim());

  if (outHtml.includes(CSS_MARKER) || outHtml.includes(JS_MARKER)) {
    throw new Error('Assembly left unreplaced inline markers');
  }

  return { html: outHtml, css, js: wrappedJs, jsFiles: JS_FILES };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const outPath = process.argv[2];
  if (!outPath) {
    console.error('Usage: node assemble.mjs <out.html>');
    process.exit(1);
  }
  const { html } = assembleHtml(WEB_DIR);
  fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
  fs.writeFileSync(outPath, html, 'utf8');
}
