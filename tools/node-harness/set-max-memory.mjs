#!/usr/bin/env node
// Rewrite the maximum page count of the first imported memory64 in a wasm
// module (rust-lld caps `--max-memory` at 16 GiB, while the patched Node/V8
// host allows 64 GiB = 1,048,576 pages), then validate by compiling with
// WebAssembly.compile under the running Node binary.
//
// Usage: node set-max-memory.mjs <in.wasm> <out.wasm> <max_pages>

import { readFileSync, writeFileSync } from 'node:fs';

const [, , srcPath, dstPath, pagesArg] = process.argv;
if (!srcPath || !dstPath || !pagesArg) {
  console.error('usage: set-max-memory.mjs <in.wasm> <out.wasm> <max_pages>');
  process.exit(2);
}
const newMax = BigInt(pagesArg);
const raw = readFileSync(srcPath);

function readUleb(buf, pos) {
  let v = 0n, shift = 0n, p = pos;
  while (true) {
    const b = buf[p++];
    v |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return [v, p];
    shift += 7n;
  }
}

function writeUleb(v) {
  const out = [];
  let x = BigInt(v);
  do {
    let b = Number(x & 0x7fn);
    x >>= 7n;
    if (x !== 0n) b |= 0x80;
    out.push(b);
  } while (x !== 0n);
  return out;
}

if (raw[0] !== 0x00 || raw[1] !== 0x61 || raw[2] !== 0x73 || raw[3] !== 0x6d) {
  throw new Error('not a wasm binary');
}

const chunks = [raw.subarray(0, 8)];
let pos = 8;
let patched = false;

while (pos < raw.length) {
  const id = raw[pos++];
  const [secLenBig, bodyStart] = readUleb(raw, pos);
  const secLen = Number(secLenBig);
  const bodyEnd = bodyStart + secLen;

  if (id === 2 && !patched) {
    // Import section: walk imports and patch the first memory64 import's maximum.
    const out = [];
    let p = bodyStart;
    const [countBig, afterCount] = readUleb(raw, p);
    const count = Number(countBig);
    out.push(...raw.subarray(p, afterCount));
    p = afterCount;

    for (let i = 0; i < count; i++) {
      const entryStart = p;
      const [modLen, p1] = readUleb(raw, p);
      p = p1 + Number(modLen);
      const [nameLen, p2] = readUleb(raw, p);
      p = p2 + Number(nameLen);
      const kind = raw[p++];
      if (kind === 0) {
        // func: typeidx
        [, p] = readUleb(raw, p);
        out.push(...raw.subarray(entryStart, p));
      } else if (kind === 1) {
        // table: reftype + limits
        p++; // reftype
        const flags = raw[p++];
        [, p] = readUleb(raw, p);
        if (flags & 1) [, p] = readUleb(raw, p);
        out.push(...raw.subarray(entryStart, p));
      } else if (kind === 2) {
        // memory: limits (flags: bit0=hasMax, bit1=shared, bit2=memory64)
        const flags = raw[p++];
        const [, afterMin] = readUleb(raw, p);
        if ((flags & 1) && (flags & 4) && !patched) {
          const [oldMax, afterMax] = readUleb(raw, afterMin);
          out.push(...raw.subarray(entryStart, afterMin));
          out.push(...writeUleb(newMax));
          p = afterMax;
          patched = true;
          console.log(`set-max-memory: memory64 import max ${oldMax} -> ${newMax} pages`);
        } else {
          p = afterMin;
          if (flags & 1) [, p] = readUleb(raw, p);
          out.push(...raw.subarray(entryStart, p));
        }
      } else if (kind === 3) {
        // global: valtype + mutability
        p += 2;
        out.push(...raw.subarray(entryStart, p));
      } else if (kind === 4) {
        // tag: attr + typeidx
        p++;
        [, p] = readUleb(raw, p);
        out.push(...raw.subarray(entryStart, p));
      } else {
        throw new Error(`unknown import kind ${kind}`);
      }
    }
    const newBody = Buffer.from(out);
    chunks.push(Buffer.from([id, ...writeUleb(newBody.length)]), newBody);
  } else {
    chunks.push(raw.subarray(pos - 1, bodyEnd));
  }
  pos = bodyEnd;
}

if (!patched) {
  throw new Error('no memory64 import with maximum found');
}

const result = Buffer.concat(chunks);
await WebAssembly.compile(result);
writeFileSync(dstPath, result);
console.log(`set-max-memory: wrote validated ${dstPath} (${result.length} bytes)`);
