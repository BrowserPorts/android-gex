// Dedicated browser PageFs Worker hosting `PageFsHost` (`runtime/src/mount.js`)
// off the main thread:
//   - Read-only Android sysroot partitions served in 0 ms from the precomputed
//     in-memory manifest, with a shared 256 KiB chunked LRU HTTP Range cache
//     (in-flight deduplication, sequential read-ahead, timeout/retry -> EIO).
//   - Writable in-memory providers for `/gexdata` (mode 0771, uid 1000:1000,
//     supporting Android `/data` via `fstab.gex-keep` and in-kernel POSIX ACLs)
//     and `/gexlog` (streaming `/gexlog/logcat.txt` writes back to the UI).

import { PageFsHost } from '../../../runtime/src/mount.js';

const CHUNK_SIZE = 256 * 1024;
const CACHE_MAX_BYTES = 128 * 1024 * 1024;
const FETCH_DEADLINE_MS = 25000;
const FETCH_RETRIES = 3;
const MAX_MEM_FILE_BYTES = 128 * 1024 * 1024;
const MAX_MEM_TOTAL_BYTES = 512 * 1024 * 1024;
const ENC = new TextEncoder();

const err = (code) => Object.assign(new Error(code), { code });

function base64ToU8(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function normRel(p) {
  const parts = String(p || '/').split('/');
  const out = [];
  for (const s of parts) {
    if (!s || s === '.') continue;
    if (s === '..') out.pop();
    else out.push(s);
  }
  return out.length ? `/${out.join('/')}` : '/';
}

function splitParent(p) {
  const n = normRel(p);
  if (n === '/') return ['/', ''];
  const idx = n.lastIndexOf('/');
  return [idx === 0 ? '/' : n.slice(0, idx), n.slice(idx + 1)];
}

// --- Bounded LRU Chunked HTTP Range Cache (with in-flight dedupe & read-ahead) ---
class ChunkCache {
  #baseUrl;
  #map = new Map(); // key -> Uint8Array (LRU order)
  #bytes = 0;
  #inflight = new Map(); // key -> Promise<Uint8Array>
  #stats = { hits: 0, misses: 0, fetches: 0, bytesFetched: 0 };

  constructor(baseUrl) {
    this.#baseUrl = baseUrl.replace(/\/+$/, '');
  }

  get stats() {
    return { ...this.#stats, cachedBytes: this.#bytes, cachedChunks: this.#map.size };
  }

  #touch(key, buf) {
    this.#map.delete(key);
    this.#map.set(key, buf);
  }

  #insert(key, buf) {
    if (this.#map.has(key)) {
      this.#bytes -= this.#map.get(key).byteLength;
      this.#map.delete(key);
    }
    this.#map.set(key, buf);
    this.#bytes += buf.byteLength;
    while (this.#bytes > CACHE_MAX_BYTES && this.#map.size > 1) {
      const oldestKey = this.#map.keys().next().value;
      const oldestVal = this.#map.get(oldestKey);
      this.#map.delete(oldestKey);
      this.#bytes -= oldestVal.byteLength;
    }
  }

  async #fetchRange(sysrootRelPath, start, endInclusive) {
    const url = `${this.#baseUrl}/sysroot/${sysrootRelPath.split('/').map(encodeURIComponent).join('/')}`;
    const expectedLen = endInclusive - start + 1;
    const deadline = Date.now() + FETCH_DEADLINE_MS;
    let lastErr = null;
    for (let attempt = 0; attempt < FETCH_RETRIES; attempt++) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), remaining);
      try {
        const resp = await fetch(url, {
          headers: { Range: `bytes=${start}-${endInclusive}` },
          signal: ac.signal,
        });
        if (resp.status === 206 || resp.status === 200) {
          const ab = await resp.arrayBuffer();
          const rawBytes = new Uint8Array(ab);
          this.#stats.fetches++;
          this.#stats.bytesFetched += rawBytes.byteLength;
          const slice = resp.status === 200
            ? rawBytes.slice(start, Math.min(rawBytes.length, endInclusive + 1))
            : rawBytes;
          if (slice.byteLength === expectedLen) return slice;
          // Short/truncated HTTP body must not be cached as EOF.
          lastErr = err('EIO');
        } else {
          // Network/server errors map to EIO, never ENOENT.
          lastErr = err('EIO');
        }
      } catch {
        lastErr = err('EIO');
      } finally {
        clearTimeout(timer);
      }
      const backoff = Math.min(80 * (attempt + 1), Math.max(0, deadline - Date.now()));
      if (backoff > 0) await new Promise((r) => setTimeout(r, backoff));
    }
    throw lastErr ?? err('EIO');
  }

  async getChunk(sysrootRelPath, fileSize, chunkIndex, prefetchNext = true) {
    const start = chunkIndex * CHUNK_SIZE;
    if (start >= fileSize) return new Uint8Array(0);
    const end = Math.min(fileSize - 1, start + CHUNK_SIZE - 1);
    const key = `${sysrootRelPath}@${chunkIndex}`;
    const hit = this.#map.get(key);
    if (hit) {
      this.#stats.hits++;
      this.#touch(key, hit);
      return hit;
    }
    this.#stats.misses++;
    let prom = this.#inflight.get(key);
    if (prom) {
      // A joined prefetch resolves to null on error; fall through to a real demand fetch.
      const existing = await prom;
      if (existing) return existing;
    }
    prom = this.#inflight.get(key);
    if (!prom) {
      prom = this.#fetchRange(sysrootRelPath, start, end).then(
        (buf) => {
          this.#inflight.delete(key);
          this.#insert(key, buf);
          return buf;
        },
        (e) => {
          this.#inflight.delete(key);
          throw e;
        },
      );
      this.#inflight.set(key, prom);
    }
    // Gentle 1-chunk read-ahead for sequential large ELF/APK/odex reads.
    if (prefetchNext && end + 1 < fileSize) {
      const nextIdx = chunkIndex + 1;
      const nextKey = `${sysrootRelPath}@${nextIdx}`;
      if (!this.#map.has(nextKey) && !this.#inflight.has(nextKey)) {
        const nStart = nextIdx * CHUNK_SIZE;
        const nEnd = Math.min(fileSize - 1, nStart + CHUNK_SIZE - 1);
        const np = this.#fetchRange(sysrootRelPath, nStart, nEnd).then(
          (buf) => { this.#inflight.delete(nextKey); this.#insert(nextKey, buf); return buf; },
          () => { this.#inflight.delete(nextKey); return null; },
        );
        this.#inflight.set(nextKey, np);
      }
    }
    return prom;
  }

  async readFile(sysrootRelPath, fileSize, off, len) {
    if (off >= fileSize || len <= 0) return new Uint8Array(0);
    const want = Math.min(len, fileSize - off);
    const firstChunk = Math.floor(off / CHUNK_SIZE);
    const lastChunk = Math.floor((off + want - 1) / CHUNK_SIZE);
    if (firstChunk === lastChunk) {
      const ch = await this.getChunk(sysrootRelPath, fileSize, firstChunk, true);
      const localOff = off - firstChunk * CHUNK_SIZE;
      return ch.subarray(localOff, Math.min(ch.length, localOff + want));
    }
    const out = new Uint8Array(want);
    let written = 0;
    for (let ci = firstChunk; ci <= lastChunk; ci++) {
      const ch = await this.getChunk(sysrootRelPath, fileSize, ci, ci === lastChunk);
      const cStart = ci * CHUNK_SIZE;
      const sliceStart = Math.max(0, off - cStart);
      const take = Math.min(ch.length - sliceStart, want - written);
      if (take <= 0) break;
      out.set(ch.subarray(sliceStart, sliceStart + take), written);
      written += take;
    }
    return written === want ? out : out.subarray(0, written);
  }
}

// --- Read-only Android sysroot partition provider backed by in-memory manifest + ChunkCache ---
function makeManifestDirProvider(partName, allPartitions, topSymlinks, overlays, cache) {
  const myNodes = allPartitions[partName];
  const decodedXattrs = new WeakMap();

  const getNodeXattr = (node, name) => {
    if (!node?.x?.[name]) return null;
    let m = decodedXattrs.get(node);
    if (!m) { m = new Map(); decodedXattrs.set(node, m); }
    let b = m.get(name);
    if (!b) { b = base64ToU8(node.x[name]); m.set(name, b); }
    return b;
  };

  const toStat = (node) => ({
    type: node.t === 'd' ? 'directory' : node.t === 'l' ? 'symlink' : 'file',
    mode: node.m,
    size: node.s,
    mtimeMs: node.mt,
    ino: node.i,
    uid: node.u,
    gid: node.g,
  });

  const lookupGlobal = (absPath) => {
    const n = normRel(absPath);
    if (topSymlinks[n]) {
      return { part: null, rel: n, node: { t: 'l', m: 0o777, s: ENC.encode(topSymlinks[n]).byteLength, mt: 0, i: 1, u: 0, g: 0, l: topSymlinks[n] } };
    }
    const parts = n.slice(1).split('/');
    const pName = parts[0];
    const pMap = allPartitions[pName];
    if (!pMap) return null;
    const rel = parts.length > 1 ? `/${parts.slice(1).join('/')}` : '/';
    const node = pMap[rel];
    return node ? { part: pName, rel, node } : null;
  };

  // Resolve symlinks inside the sysroot jail (matching run-node.mjs resolveInside, max 40 hops).
  const resolveInside = (relPath) => {
    let curAbs = normRel(relPath) === '/' ? `/${partName}` : `/${partName}${normRel(relPath)}`;
    for (let hops = 0; hops < 40; hops++) {
      // Check intermediate path components for symlinks when direct lookup misses.
      let hit = lookupGlobal(curAbs);
      if (!hit) {
        const segs = curAbs.slice(1).split('/');
        let built = '';
        let redirected = false;
        for (let i = 0; i < segs.length; i++) {
          built += `/${segs[i]}`;
          const step = lookupGlobal(built);
          if (!step) throw err('ENOENT');
          if (step.node.t === 'l') {
            const target = step.node.l;
            const rest = segs.slice(i + 1).join('/');
            const base = target.startsWith('/') ? target : `${built.slice(0, built.lastIndexOf('/')) || '/'}/${target}`;
            curAbs = normRel(rest ? `${base}/${rest}` : base);
            redirected = true;
            break;
          }
        }
        if (redirected) continue;
        throw err('ENOENT');
      }
      if (hit.node.t !== 'l') return hit;
      const target = hit.node.l;
      const [parent] = splitParent(curAbs);
      curAbs = target.startsWith('/') ? normRel(target) : normRel(`${parent}/${target}`);
    }
    throw err('ELOOP');
  };

  const overlayOf = (p) => overlays?.get(normRel(p)) ?? null;

  return {
    lstat(p) {
      const ov = overlayOf(p);
      if (ov) return { type: 'file', mode: ov.mode, size: ov.bytes.length, mtimeMs: ov.mtimeMs, ino: ov.ino, uid: 0, gid: 0 };
      const rel = normRel(p);
      const node = myNodes[rel];
      if (!node) throw err('ENOENT');
      return toStat(node);
    },
    stat(p) {
      const ov = overlayOf(p);
      if (ov) return { type: 'file', mode: ov.mode, size: ov.bytes.length, mtimeMs: ov.mtimeMs, ino: ov.ino, uid: 0, gid: 0 };
      const hit = resolveInside(p);
      return toStat(hit.node);
    },
    getxattr(p, name) {
      if (overlayOf(p)) return null;
      const node = myNodes[normRel(p)];
      if (!node) return null;
      if (name === 'security.selinux' || name === 'system.posix_acl_access' || name === 'system.posix_acl_default') {
        return getNodeXattr(node, name);
      }
      return null;
    },
    readlink(p) {
      if (overlayOf(p)) throw err('EINVAL');
      const node = myNodes[normRel(p)];
      if (!node) throw err('ENOENT');
      if (node.t !== 'l') throw err('EINVAL');
      return node.l;
    },
    readdir(p) {
      const hit = resolveInside(p);
      if (hit.node.t !== 'd') throw err('ENOTDIR');
      const list = (hit.node.c ?? []).map(([name, t]) => ({
        name,
        type: t === 'd' ? 'directory' : t === 'l' ? 'symlink' : 'file',
      }));
      if (overlays && hit.part === partName) {
        const dir = normRel(p);
        const prefix = dir === '/' ? '/' : `${dir}/`;
        const seen = new Set(list.map((d) => d.name));
        for (const k of overlays.keys()) {
          if (!k.startsWith(prefix)) continue;
          const rest = k.slice(prefix.length);
          const nm = rest.includes('/') ? rest.slice(0, rest.indexOf('/')) : rest;
          if (nm && !seen.has(nm)) {
            seen.add(nm);
            list.push({ name: nm, type: rest.includes('/') ? 'directory' : 'file' });
          }
        }
      }
      return list;
    },
    open(p, opts) {
      const ov = overlayOf(p);
      if (ov) {
        if (opts?.create && opts?.exclusive) throw err('EEXIST');
        if (opts?.write || opts?.truncate || opts?.append) throw err('EROFS');
        return { bytes: ov.bytes };
      }
      const wantWrite = !!(opts?.write || opts?.truncate || opts?.append);
      let hit;
      try {
        hit = resolveInside(p);
      } catch (e) {
        if (opts?.create && e?.code === 'ENOENT') {
          const [parent] = splitParent(p);
          if (!myNodes[parent]) throw e;
          throw err('EROFS');
        }
        throw e;
      }
      if (opts?.create && opts?.exclusive) throw err('EEXIST');
      if (wantWrite) throw err('EROFS');
      if (hit.node.t === 'd') throw err('EISDIR');
      const sysrootRel = hit.rel === '/' ? hit.part : `${hit.part}${hit.rel}`;
      return { sysrootRel, size: hit.node.s };
    },
    async read(h, off, len) {
      if (h.bytes) {
        return off >= h.bytes.length ? new Uint8Array(0) : h.bytes.subarray(off, Math.min(h.bytes.length, off + len));
      }
      return cache.readFile(h.sysrootRel, h.size, off, len);
    },
    write() { throw err('EROFS'); },
    close() {},
    mkdir() { throw err('EROFS'); },
    unlink() { throw err('EROFS'); },
    rmdir() { throw err('EROFS'); },
    rename() { throw err('EROFS'); },
    truncate() { throw err('EROFS'); },
    chmod() { throw err('EROFS'); },
    utimes() { throw err('EROFS'); },
    symlink() { throw err('EROFS'); },
  };
}

// --- Writable in-memory directory provider (inode-backed open handles) ---
function makeMemDirProvider({
  rootMode = 0o755,
  rootUid = 0,
  rootGid = 0,
  inoBase = 0x100000,
  maxTotalBytes = MAX_MEM_TOTAL_BYTES,
  discardContent = null,
  onWrite = null,
} = {}) {
  let nextIno = inoBase;
  let totalBytes = 0;
  const nowMs = () => Date.now();
  const makeDir = (mode, uid, gid) => ({
    type: 'directory',
    mode: mode & 0o7777,
    uid,
    gid,
    mtimeMs: nowMs(),
    ino: nextIno++,
    children: new Map(),
  });
  const makeFile = (mode, uid, gid) => ({
    type: 'file',
    mode: mode & 0o7777,
    uid,
    gid,
    mtimeMs: nowMs(),
    ino: nextIno++,
    data: new Uint8Array(0),
    size: 0,
    openCount: 0,
    unlinked: false,
  });
  const makeLink = (target, uid, gid) => ({
    type: 'symlink',
    mode: 0o777,
    uid,
    gid,
    mtimeMs: nowMs(),
    ino: nextIno++,
    target,
    targetByteLength: ENC.encode(target).byteLength,
  });

  const root = makeDir(rootMode, rootUid, rootGid);

  const statOf = (node) => ({
    type: node.type,
    mode: node.mode,
    size: node.type === 'file' ? node.size : node.type === 'symlink' ? node.targetByteLength : 4096,
    mtimeMs: node.mtimeMs,
    ino: node.ino,
    uid: node.uid,
    gid: node.gid,
  });

  const containsDir = (anc, target) => {
    if (anc === target) return true;
    if (anc.type !== 'directory') return false;
    for (const child of anc.children.values()) {
      if (child.type === 'directory' && containsDir(child, target)) return true;
    }
    return false;
  };

  const lookup = (p, followLast = true, hops = 0) => {
    if (hops > 40) throw err('ELOOP');
    const n = normRel(p);
    if (n === '/') return { node: root, parent: null, name: '' };
    const segs = n.slice(1).split('/');
    let cur = root;
    let curPath = '';
    for (let i = 0; i < segs.length; i++) {
      if (cur.type !== 'directory') throw err('ENOTDIR');
      const name = segs[i];
      const next = cur.children.get(name);
      if (!next) throw err('ENOENT');
      const isLast = i === segs.length - 1;
      if (next.type === 'symlink' && (!isLast || followLast)) {
        const rest = segs.slice(i + 1).join('/');
        const base = next.target.startsWith('/') ? next.target : `${curPath || '/'}/${next.target}`;
        return lookup(rest ? `${base}/${rest}` : base, followLast, hops + 1);
      }
      if (isLast) return { node: next, parent: cur, name };
      cur = next;
      curPath += `/${name}`;
    }
    return { node: cur, parent: null, name: '' };
  };

  const resolveParent = (p) => {
    const n = normRel(p);
    if (n === '/') throw err('EEXIST');
    const [parentPath, name] = splitParent(n);
    const { node: parent } = lookup(parentPath, true);
    if (parent.type !== 'directory') throw err('ENOTDIR');
    return { parent, name, norm: n };
  };

  const ensureCap = (node, need) => {
    if (need > MAX_MEM_FILE_BYTES) throw err('EFBIG');
    if (need <= node.data.byteLength) return;
    let cap = Math.max(4096, node.data.byteLength || 4096);
    while (cap < need) cap = Math.min(MAX_MEM_FILE_BYTES, cap * 2);
    const delta = cap - node.data.byteLength;
    if (totalBytes + delta > maxTotalBytes) {
      if (totalBytes + (need - node.data.byteLength) > maxTotalBytes) throw err('ENOSPC');
      cap = need;
    }
    let next;
    try {
      next = new Uint8Array(cap);
    } catch {
      throw err('ENOSPC');
    }
    next.set(node.data.subarray(0, node.size), 0);
    totalBytes += cap - node.data.byteLength;
    node.data = next;
  };

  const releaseIfOrphaned = (node) => {
    if (node?.type === 'file' && node.unlinked && node.openCount <= 0 && node.data.byteLength > 0) {
      totalBytes = Math.max(0, totalBytes - node.data.byteLength);
      node.data = new Uint8Array(0);
      node.size = 0;
    }
  };

  const resolveCreatePath = (p, hops = 0) => {
    if (hops > 40) throw err('ELOOP');
    const n = normRel(p);
    let direct = null;
    try { direct = lookup(n, false); } catch (e) { if (e?.code !== 'ENOENT') throw e; }
    if (direct && direct.node.type === 'symlink') {
      const [parentPath] = splitParent(n);
      const target = direct.node.target;
      const nextPath = target.startsWith('/') ? normRel(target) : normRel(`${parentPath}/${target}`);
      return resolveCreatePath(nextPath, hops + 1);
    }
    return n;
  };

  return {
    lstat(p) { return statOf(lookup(p, false).node); },
    stat(p) { return statOf(lookup(p, true).node); },
    getxattr() { return null; },
    readlink(p) {
      const { node } = lookup(p, false);
      if (node.type !== 'symlink') throw err('EINVAL');
      return node.target;
    },
    readdir(p) {
      const { node } = lookup(p, true);
      if (node.type !== 'directory') throw err('ENOTDIR');
      const out = [];
      for (const [name, child] of node.children) out.push({ name, type: child.type });
      return out;
    },
    open(p, opts) {
      if (opts?.create && opts?.exclusive) {
        // O_CREAT | O_EXCL must fail with EEXIST even for a dangling symlink.
        let direct = null;
        try { direct = lookup(p, false); } catch (e) { if (e?.code !== 'ENOENT') throw e; }
        if (direct) throw err('EEXIST');
      }
      let hit = null;
      try { hit = lookup(p, true); } catch (e) { if (e?.code !== 'ENOENT') throw e; }
      if (hit) {
        if (opts?.create && opts?.exclusive) throw err('EEXIST');
        if (hit.node.type === 'directory') throw err('EISDIR');
        if (opts?.truncate) {
          hit.node.size = 0;
          hit.node.mtimeMs = nowMs();
        }
        hit.node.openCount++;
        return { node: hit.node, path: normRel(p), append: !!opts?.append };
      }
      if (!opts?.create) throw err('ENOENT');
      const createPath = resolveCreatePath(p);
      const { parent, name, norm } = resolveParent(createPath);
      const file = makeFile(opts?.mode ?? 0o644, 0xffffffff, 0xffffffff);
      file.openCount = 1;
      parent.children.set(name, file);
      parent.mtimeMs = nowMs();
      return { node: file, path: norm, append: !!opts?.append };
    },
    read(h, off, len) {
      const node = h.node;
      if (off >= node.size || len <= 0 || node.data.byteLength === 0) return new Uint8Array(0);
      return node.data.subarray(off, Math.min(node.size, node.data.byteLength, off + len));
    },
    write(h, off, data) {
      const node = h.node;
      if (discardContent?.(h.path)) {
        node.size += data.byteLength;
        node.mtimeMs = nowMs();
        if (onWrite) onWrite(h.path, data);
        return data.byteLength;
      }
      const at = h.append ? node.size : off;
      const end = at + data.byteLength;
      ensureCap(node, end);
      if (at > node.size) node.data.fill(0, node.size, at);
      node.data.set(data, at);
      if (end > node.size) node.size = end;
      node.mtimeMs = nowMs();
      if (onWrite) onWrite(h.path, data);
      return data.byteLength;
    },
    close(h) {
      if (h?.node && h.node.type === 'file') {
        h.node.openCount = Math.max(0, h.node.openCount - 1);
        releaseIfOrphaned(h.node);
      }
    },
    mkdir(p, mode) {
      const { parent, name } = resolveParent(p);
      if (parent.children.has(name)) throw err('EEXIST');
      parent.children.set(name, makeDir(mode ?? 0o755, 0xffffffff, 0xffffffff));
      parent.mtimeMs = nowMs();
    },
    unlink(p) {
      const { parent, name } = resolveParent(p);
      const child = parent.children.get(name);
      if (!child) throw err('ENOENT');
      if (child.type === 'directory') throw err('EISDIR');
      parent.children.delete(name);
      if (child.type === 'file') {
        child.unlinked = true;
        releaseIfOrphaned(child);
      }
      parent.mtimeMs = nowMs();
    },
    rmdir(p) {
      const { parent, name } = resolveParent(p);
      const child = parent.children.get(name);
      if (!child) throw err('ENOENT');
      if (child.type !== 'directory') throw err('ENOTDIR');
      if (child.children.size > 0) throw err('ENOTEMPTY');
      parent.children.delete(name);
      parent.mtimeMs = nowMs();
    },
    rename(a, b) {
      const src = resolveParent(a);
      const node = src.parent.children.get(src.name);
      if (!node) throw err('ENOENT');
      const dst = resolveParent(b);
      const existing = dst.parent.children.get(dst.name);
      if (existing === node) return;
      if (node.type === 'directory' && containsDir(node, dst.parent)) throw err('EINVAL');
      if (existing) {
        if (existing.type === 'directory' && node.type !== 'directory') throw err('EISDIR');
        if (existing.type !== 'directory' && node.type === 'directory') throw err('ENOTDIR');
        if (existing.type === 'directory' && existing.children.size > 0) throw err('ENOTEMPTY');
        if (existing.type === 'file') {
          existing.unlinked = true;
          releaseIfOrphaned(existing);
        }
      }
      src.parent.children.delete(src.name);
      dst.parent.children.set(dst.name, node);
      src.parent.mtimeMs = nowMs();
      dst.parent.mtimeMs = nowMs();
    },
    truncate(p, len, h) {
      const node = h ? h.node : lookup(p, true).node;
      if (node.type === 'directory') throw err('EISDIR');
      if (len > node.size) {
        ensureCap(node, len);
        node.data.fill(0, node.size, len);
      }
      node.size = len;
      node.mtimeMs = nowMs();
    },
    chmod(p, mode) {
      const { node } = lookup(p, true);
      node.mode = mode & 0o7777;
      node.mtimeMs = nowMs();
    },
    utimes(p, mt) {
      const { node } = lookup(p, true);
      node.mtimeMs = mt instanceof Date ? mt.getTime() : Number(mt);
    },
    symlink(target, p) {
      const { parent, name } = resolveParent(p);
      if (parent.children.has(name)) throw err('EEXIST');
      parent.children.set(name, makeLink(target, 0xffffffff, 0xffffffff));
      parent.mtimeMs = nowMs();
    },
  };
}

let host = null;
let cache = null;

self.onmessage = async (ev) => {
  const msg = ev.data;
  if (msg?.kind === 'init') {
    try {
      const { ctl, baseUrl, manifestUrl, topSymlinks, overlays = {} } = msg;
      const ac = new AbortController();
      const fetchTimer = setTimeout(() => ac.abort(), 30000);
      let resp;
      try {
        resp = await fetch(manifestUrl, { signal: ac.signal });
      } finally {
        clearTimeout(fetchTimer);
      }
      if (!resp.ok) throw new Error(`Failed to fetch sysroot manifest (${resp.status})`);
      const { partitions } = await resp.json();

      cache = new ChunkCache(baseUrl);
      host = new PageFsHost(null, { shared: true, ctl, opTimeoutMs: 30000 });

      const mounts = [];
      let nextOverlayIno = 0x70000000;
      for (const partName of Object.keys(partitions)) {
        const gpath = `/${partName}`;
        const prefix = `${gpath}/`;
        let partOverlays = null;
        for (const [gp, info] of Object.entries(overlays)) {
          if (gp.startsWith(prefix)) {
            partOverlays ??= new Map();
            partOverlays.set(gp.slice(gpath.length), {
              bytes: base64ToU8(info.b64),
              mode: info.mode ?? 0o644,
              mtimeMs: typeof info.mtime === 'number' ? info.mtime * 1000 : Date.now(),
              ino: nextOverlayIno++,
            });
          }
        }
        const id = host.add(makeManifestDirProvider(partName, partitions, topSymlinks ?? {}, partOverlays, cache));
        mounts.push([gpath, id, true]);
      }

      // Writable /gexdata (mode 0771, uid 1000:1000 for Android /data via fstab.gex-keep)
      const dataId = host.add(makeMemDirProvider({
        rootMode: 0o771,
        rootUid: 1000,
        rootGid: 1000,
        inoBase: 0x20000000,
      }));
      mounts.push(['/gexdata', dataId, false]);

      // Writable /gexlog (streams logcat.txt lines live back to orchestrator/UI without retaining content in RAM)
      const logDec = new TextDecoder();
      let logCarry = '';
      const logId = host.add(makeMemDirProvider({
        rootMode: 0o777,
        rootUid: 0,
        rootGid: 0,
        inoBase: 0x30000000,
        discardContent: (relPath) => relPath.endsWith('logcat.txt'),
        onWrite(relPath, bytes) {
          if (!relPath.endsWith('logcat.txt')) return;
          const chunk = logCarry + logDec.decode(bytes, { stream: true });
          const lines = chunk.split('\n');
          logCarry = lines.pop() ?? '';
          if (lines.length > 0) self.postMessage({ kind: 'logcat', lines });
        },
      }));
      mounts.push(['/gexlog', logId, false]);

      self.postMessage({ kind: 'ready', mounts });
    } catch (e) {
      self.postMessage({ kind: 'error', message: String(e?.stack ?? e) });
    }
    return;
  }
  if (msg?.kind === 'stats') {
    self.postMessage({ kind: 'stats', id: msg.id, cache: cache?.stats ?? null });
    return;
  }
  if (msg?.kind === 'stop') {
    host?.stop();
    self.close();
  }
};
