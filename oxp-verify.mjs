#!/usr/bin/env node
// Verifies an OXP 0.6 package: node oxp-verify.mjs game.oxp [--files]
// No dependencies. Needs Node 22.15 or later (with built-in zstd).
// Exit code: 0 = valid, 1 = invalid, 2 = could not be checked.
import fs from 'node:fs';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const NONE16 = 0xffff, NONE32 = 0xffffffff, MiB = 1 << 20;
const PROGRAMS = { 1: 'base', 2: 'update', 3: 'dlc', 4: 'A (Switch 2 Edition)', 5: 'B (Switch 2 Edition)' };
const SECTIONS = {
  1: 'Code', 2: 'Data', 3: 'Control', 4: 'Logo', 5: 'Manual', 6: 'Legal',
  9: 'Signature', 10: 'Signature state', 11: 'Language', 16: 'Reference',
};
const PAYLOAD = new Set([1, 2, 4, 5, 6]);

class Bad extends Error {}
const need = (ok, text) => { if (!ok) throw new Bad(text); };
const sha = (data) => crypto.createHash('sha256').update(data).digest();
const hex = (value, width = 16) => value.toString(16).toUpperCase().padStart(width, '0');
const align = (n) => Math.ceil(n / 16) * 16;
const size = (n) => n < MiB ? `${(n / 1024).toFixed(1)} KiB`
  : n < 1024 * MiB ? `${(n / MiB).toFixed(1)} MiB` : `${(n / 1024 / MiB).toFixed(2)} GiB`;
const text = (bytes, what) => {
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch { throw new Bad(`${what}: not valid UTF-8`); }
};

const args = process.argv.slice(2);
const listFiles = args.includes('--files');
const path = args.find((a) => !a.startsWith('--'));
if (!path) {
  console.error('Usage: node oxp-verify.mjs <file.oxp> [--files]');
  process.exit(2);
}
if (!zlib.zstdDecompressSync) {
  console.error('Node 22.15 or later is required (with zstd).');
  process.exit(2);
}

let fd, fileSize;
try {
  fd = fs.openSync(path, 'r');
  fileSize = fs.fstatSync(fd).size;
} catch (error) {
  console.error(`Cannot open: ${error.message}`);
  process.exit(2);
}

function read(offset, length) {
  need(offset >= 0 && length >= 0 && offset + length <= fileSize, 'read outside the file');
  const out = Buffer.allocUnsafe(length);
  for (let done = 0; done < length;) {
    const got = fs.readSync(fd, out, done, Math.min(length - done, 512 * MiB), offset + done);
    if (!got) throw new Error('the file changed while it was being read');
    done += got;
  }
  return out;
}
// A u64 offset as a number; nothing larger than the file is valid.
function u64(buffer, at, what) {
  const value = buffer.readBigUInt64LE(at);
  need(value <= BigInt(fileSize), `${what} points outside the file`);
  return Number(value);
}
function needZeros(from, to, what) {
  for (let at = from; at < to; at += MiB)
    need(read(at, Math.min(MiB, to - at)).every((b) => b === 0), `${what}: the padding is not zero`);
}

const warnings = [], errors = [];
const warn = (message) => { if (!warnings.includes(message)) warnings.push(message); };

// Length of the first zstd frame: a block must be exactly one (12.1).
function frameLength(b) {
  need(b.length >= 6 && b.readUInt32LE(0) === 0xfd2fb528, 'not a zstd frame');
  const d = b[4], single = d >> 5 & 1;
  need((d & 3) === 0, 'the zstd frame uses a dictionary');
  let at = 5 + (single ? 0 : 1) + [single, 2, 4, 8][d >> 6];
  for (let last = 0; !last;) {
    need(at + 3 <= b.length, 'truncated zstd frame');
    const head = b.readUIntLE(at, 3), kind = head >> 1 & 3;
    last = head & 1;
    at += 3 + (kind === 1 ? 1 : head >> 3);
  }
  return at + (d & 4 ? 4 : 0);
}

// Reads a file system payload (8.2) as it arrives, without keeping all of it.
class Payload {
  constructor(total, capture) {
    this.total = total; this.capture = capture; this.head = Buffer.alloc(0);
    this.at = 0; this.files = null; this.captured = null;
  }
  feed(chunk) {
    if (!this.files) {
      this.head = Buffer.concat([this.head, chunk]);
      this.parse();
    }
    if (this.wanted) {
      const { offset, length } = this.wanted;
      const from = Math.max(offset, this.at), to = Math.min(offset + length, this.at + chunk.length);
      if (from < to) chunk.copy(this.captured, from - offset, from - this.at, to - this.at);
    }
    this.at += chunk.length;
  }
  parse() {
    const h = this.head;
    if (h.length < 8) return;
    const count = h.readUInt32LE(0), names = 8 + count * 24;
    need(names <= this.total, 'the file table does not fit in the section');
    if (h.length < names) return;
    let nameBytes = 0;
    for (let i = 0; i < count; i++) nameBytes += h.readUInt16LE(8 + i * 24 + 4);
    need(names + nameBytes <= this.total, 'the names do not fit in the section');
    if (h.length < names + nameBytes) return;
    if (h.readUInt32LE(4)) warn('there are non-zero reserved fields');
    const files = [];
    let nameAt = 0, data = names + nameBytes, previous = null;
    for (let i = 0; i < count; i++) {
      const r = 8 + i * 24, length = h.readUInt16LE(r + 4);
      need(h.readUInt32LE(r) === nameAt, `file ${i}: there are gaps between the names`);
      if (h.readUInt16LE(r + 6)) warn('there are non-zero reserved fields');
      const raw = h.subarray(names + nameAt, names + nameAt + length), name = text(raw, `file ${i}`);
      need(length && !name.startsWith('/') && !name.includes('\0') && !name.split('/').includes('..'),
        `path not allowed: ${JSON.stringify(name)}`);
      const order = previous ? Buffer.compare(previous, raw) : -1;
      need(order !== 0, `duplicate path: ${name}`);
      need(order < 0, `files are not in path order: ${name}`);
      previous = raw;
      const bytes = h.readBigUInt64LE(r + 16);
      need(bytes <= BigInt(this.total - data), `${name}: does not fit in the section`);
      const length64 = Number(bytes);
      need(h.readBigUInt64LE(r + 8) === BigInt(length64 ? data : 0), `${name}: wrong offset`);
      files.push({ name, offset: data, length: length64 });
      nameAt += length; data += length64;
    }
    need(data === this.total, 'extra data after the last file');
    this.files = files; this.head = null;
    this.wanted = this.capture && files.find((f) => f.name === this.capture);
    if (this.wanted) this.captured = Buffer.alloc(this.wanted.length);
  }
}

function structure() {
  // 1. Magic and version
  need(fileSize >= 0xe4, 'too small to be an OXP');
  const h = read(0, 0xe4);
  need(!h.every((b) => b === 0), 'the header is empty: the dump was interrupted before it finished');
  need(h.readUInt32LE(0) === 0x0050584f, 'not an OXP (wrong magic)');
  const major = h.readUInt16LE(4), minor = h.readUInt16LE(6);
  need(major === 0 && minor === 6, `version ${major}.${minor} is not supported (only 0.6)`);
  // 2. Header hash
  const blank = Buffer.from(h);
  blank.fill(0, 0xc4);
  need(sha(blank).equals(h.subarray(0xc4)), 'step 2: wrong header hash');
  if (h.subarray(0xa0, 0xc4).some((b) => b)) warn('there are non-zero reserved fields');

  // 3. Bounds and order of the regions
  need(h.readBigUInt64LE(0x20) === BigInt(fileSize),
    `step 3: should be ${h.readBigUInt64LE(0x20)} bytes and is ${fileSize} (incomplete copy?)`);
  const programCount = h.readUInt32LE(0x10), sectionCount = h.readUInt32LE(0x1c);
  const regions = [
    ['program table', u64(h, 0x08, 'the program table'), programCount * 0x30],
    ['language table', u64(h, 0x54, 'the language table'), h.readUInt32LE(0x5c)],
    ['section index', u64(h, 0x14, 'the section index'), sectionCount * 0x70],
  ];
  const copy = u64(h, 0x28, 'the duplicate index'), copySize = h.readUInt32LE(0x30);
  need(programCount > 0, 'step 3: there are no programs');
  need(copySize === sectionCount * 0x70 && copy + copySize === fileSize && copy % 16 === 0,
    'step 3: the duplicate index is not at the end or has the wrong size');
  let end = 0xe4;
  for (const [name, at, length] of regions) {
    need(at % 16 === 0 && at >= end && at + length <= copy, `step 3: ${name} misplaced or overlapping`);
    needZeros(end, at, name);
    end = at + length;
  }

  // 4. Table hashes
  const programTable = read(regions[0][1], regions[0][2]);
  const languageTable = read(regions[1][1], regions[1][2]);
  let index = read(regions[2][1], regions[2][2]);
  if (!sha(index).equals(h.subarray(0x34, 0x54))) {
    index = read(copy, copySize);
    need(sha(index).equals(h.subarray(0x34, 0x54)), 'step 4: the section index and its copy are damaged');
    errors.push('step 4: the primary section index is damaged (the copy at the end is good)');
  } else if (!read(copy, copySize).equals(index)) {
    errors.push('the duplicate section index is damaged (the primary is good)');
  }
  need(sha(programTable).equals(h.subarray(0x80, 0xa0)), 'step 4: wrong program table hash');
  need(sha(languageTable).equals(h.subarray(0x60, 0x80)), 'step 4: wrong language table hash');

  const languages = [], seen = new Set();
  for (let at = 0; at < languageTable.length;) {
    need(at + 4 <= languageTable.length, 'truncated language table');
    const raw = languageTable.readUInt16LE(at), length = languageTable.readUInt16LE(at + 2);
    need(length >= 1 && length <= 64 && at + 4 + length <= languageTable.length, 'language with a wrong length');
    const label = text(languageTable.subarray(at + 4, at + 4 + length), 'language');
    need(!seen.has(`${raw}:${label}`), `duplicate language: ${label}`);
    seen.add(`${raw}:${label}`);
    languages.push({ raw, label });
    at += 4 + length;
  }

  const programs = [];
  for (let i = 0; i < programCount; i++) {
    const r = programTable.subarray(i * 0x30, (i + 1) * 0x30);
    if (r[1] || r.readUInt32LE(0x14) || r.subarray(0x24).some((b) => b))
      warn('there are non-zero reserved fields');
    programs.push({
      type: r[0], language: r.readUInt16LE(2), parent: r.readUInt32LE(4), id: r.readBigUInt64LE(8),
      version: r.readUInt32LE(0x10), parentId: r.readBigUInt64LE(0x18),
    });
  }

  const sections = [], blocks = [];
  let tablesEnd = align(end);
  const tables = [];
  for (let i = 0; i < sectionCount; i++) {
    const r = index.subarray(i * 0x70, (i + 1) * 0x70), flags = r.readUInt16LE(2);
    const s = {
      type: r.readUInt16LE(0), zstd: flags & 1, program: r.readUInt32LE(4), id: r.readUInt32LE(8),
      language: r.readUInt16LE(0x0c), size: Number(r.readBigUInt64LE(0x18)), table: r.readUInt32LE(0x28),
      count: r.readUInt32LE(0x2c), exponent: r[0x30], hash: r.subarray(0x38, 0x58), blocks: [],
    };
    s.name = `program ${s.program}, ${SECTIONS[s.type] ?? `type 0x${hex(s.type, 4)}`}`;
    if (flags >> 2 || r.readUInt16LE(0x0e) || r.subarray(0x31, 0x38).some((b) => b) || r.subarray(0x58).some((b) => b))
      warn('there are non-zero reserved fields');
    need(s.program < programCount, `${s.name}: the program does not exist`);
    need(s.exponent >= 14 && s.exponent <= 23, `${s.name}: block size out of range`);
    need(Number.isSafeInteger(s.size) && s.count === Math.ceil(s.size / 2 ** s.exponent),
      `${s.name}: the number of blocks does not match its size`);
    if (s.type === 11) {
      need(s.language < languages.length, `${s.name}: unknown language`);
      s.name += ` ${languages[s.language].label}`;
    } else {
      need(s.language === NONE16, `${s.name}: should not have a language`);
    }
    if (s.count) {
      const length = s.count * 0x30;
      need(s.table >= tablesEnd && s.table + length <= Math.min(copy, 2 ** 32),
        `step 3: ${s.name}: misplaced block table`);
      tables.push({ at: s.table, end: s.table + length, name: s.name });
      const t = read(s.table, length);
      for (let b = 0; b < s.count; b++) {
        const e = t.subarray(b * 0x30, (b + 1) * 0x30);
        if (e.readUInt32LE(0x0c)) warn('there are non-zero reserved fields');
        const block = {
          offset: u64(e, 0, `${s.name}, block ${b}`), length: e.readUInt32LE(8),
          hash: e.subarray(0x10), zstd: s.zstd,
          raw: b === s.count - 1 ? s.size - b * 2 ** s.exponent : 2 ** s.exponent,
        };
        need(block.length > 0 && block.offset + block.length <= copy, `step 3: ${s.name}, block ${b}: outside the data`);
        need(s.zstd ? block.length <= block.raw + (block.raw >> 7) + 1024 : block.length === block.raw,
          `${s.name}, block ${b}: wrong stored size`);
        s.blocks.push(block);
        blocks.push(block);
      }
    }
    sections.push(s);
  }
  tables.sort((a, b) => a.at - b.at);
  for (const t of tables) {
    need(t.at >= end, `step 3: ${t.name}: overlapping block table`);
    needZeros(end, t.at, 'block tables');
    end = t.end;
  }
  blocks.sort((a, b) => a.offset - b.offset);
  let previous = null, unique = 0, shared = 0;
  for (const b of blocks) {
    if (previous && b.offset === previous.offset) {
      need(b.length === previous.length && b.zstd === previous.zstd && b.hash.equals(previous.hash),
        'step 3: two different blocks share a position');
      shared += b.length;
      continue;
    }
    need(b.offset >= end, 'step 3: there are blocks that overlap or come before the data');
    needZeros(end, b.offset, 'data');
    end = b.offset + b.length;
    previous = b;
    unique++;
  }
  needZeros(end, copy, 'data');
  return { programs, languages, sections, unique, shared };
}

function references(pkg) {
  const byId = new Map();
  for (const s of pkg.sections) {
    const key = `${s.program}:${s.id}`;
    need(!byId.has(key), `${s.name}: duplicate identifier ${s.id}`);
    byId.set(key, s);
  }
  for (const s of pkg.sections.filter((x) => x.type === 16)) {
    need(s.size === 8 && !s.zstd, `step 5: ${s.name}: a reference is 8 uncompressed bytes`);
    const data = read(s.blocks[0].offset, 8);
    need(sha(data).equals(s.blocks[0].hash), `step 5: ${s.name}: damaged block`);
    s.next = byId.get(`${data.readUInt32LE(0)}:${data.readUInt32LE(4)}`);
    need(s.next, `step 5: ${s.name}: broken reference`);
  }
  for (const s of pkg.sections) {
    s.target = s;
    for (let depth = 0; s.target.type === 16; s.target = s.target.next)
      need(++depth <= 8, `step 5: ${s.name}: cycle or more than 8 chained references`);
  }
}

function composition({ programs, languages, sections }) {
  const types = programs.map((p) => p.type), count = (t) => types.filter((x) => x === t).length;
  need(types.every((t) => PROGRAMS[t]), 'there is an unknown program type');
  const pair = count(4) || count(5), games = count(1);
  need(pair ? count(4) === 1 && count(5) === 1 && !games && types[0] === 4 && types[1] === 5
    : games ? games === 1 && types[0] === 1 : true, 'section 7: wrong combination or order of programs');
  if (pair) {
    need(programs[0].id === programs[1].id, 'programs A and B have different Title IDs');
    need(programs[0].version === programs[1].version, 'programs A and B have different versions');
  }
  const triples = new Set();
  programs.forEach((p, i) => {
    const triple = `${p.type}:${p.id}:${p.version}`, who = `program ${i}`;
    need(!triples.has(triple), `${who}: duplicate program`);
    triples.add(triple);
    need(p.language === NONE16 || p.language < languages.length, `${who}: unknown main language`);
    if (p.parent !== NONE32) {
      need(p.parent < programs.length && p.parent !== i && programs[p.parent].id === p.parentId,
        `${who}: the parent does not match`);
      need(programs[p.parent].type !== 5, `${who}: the parent must be program A`);
    }
    const own = sections.filter((s) => s.program === i).map((s) => s.target), n = (t) => own.filter((s) => s.type === t).length;
    for (const t of [1, 2, 3, 4, 5, 6, 9, 10]) need(n(t) <= 1, `${who}: duplicate ${SECTIONS[t]} section`);
    const spoken = own.filter((s) => s.type === 11).map((s) => s.language);
    need(new Set(spoken).size === spoken.length, `${who}: duplicate language`);
    if (p.type === 3) {
      need(!n(1) && !n(3) && !n(9) && !n(10), `${who}: a DLC has no Code, Control or signature`);
      if (!n(2)) warn(`${who}: the DLC has no data`);
    } else {
      if (p.type !== 2) need(n(1) && n(3), `${who}: Code or Control is missing`);
      need(n(10) === n(1), `${who}: Signature state must accompany Code`);
      if (p.type !== 2 && !n(4)) warn(`${who}: no logo`);
    }
    p.own = own;
  });
}

// Steps 6 and 7, and the content of each section. Keeps only what is needed.
function content(s, progress) {
  const total = crypto.createHash('sha256'), damaged = [], small = [];
  const keep = [3, 9, 10, 11].includes(s.type);
  if (keep) need(s.size <= 64 * MiB, `${s.name}: too large`);
  let payload = PAYLOAD.has(s.type) ? new Payload(s.size, s.type === 1 ? 'main.npdm' : null) : null, problem = null;
  s.blocks.forEach((b, i) => {
    const stored = read(b.offset, b.length);
    let raw = null, why = null;
    if (!sha(stored).equals(b.hash)) why = 'wrong hash';
    else if (!s.zstd) raw = stored;
    else {
      try {
        need(frameLength(stored) === stored.length, 'not a single zstd frame');
        raw = zlib.zstdDecompressSync(stored, {
          maxOutputLength: b.raw, params: { [zlib.constants.ZSTD_d_windowLogMax]: 23 },
        });
        need(raw.length === b.raw, 'wrong uncompressed size');
      } catch (error) { why = error.message; raw = null; }
    }
    if (why) {
      damaged.push(i);
      errors.push(`step 6: ${s.name}, block ${i} of ${s.count}: ${why}`);
      raw = Buffer.alloc(b.raw);
    }
    total.update(raw);
    if (keep) small.push(raw);
    if (payload && !problem) {
      try { payload.feed(raw); } catch (error) {
        if (!(error instanceof Bad)) throw error;
        problem = error.message;
      }
    }
    progress(b.raw);
  });
  if (!damaged.length && !total.digest().equals(s.hash)) errors.push(`step 7: ${s.name}: wrong section hash`);
  if (payload && !payload.files && !problem) problem = 'truncated file table';
  if (problem && !damaged.length) errors.push(`${s.name}: ${problem}`);
  s.ok = !damaged.length;
  s.data = keep ? Buffer.concat(small) : null;
  s.files = payload?.files ?? null;
  s.npdm = payload?.captured ?? null;
  if (damaged.length && s.files) {
    const step = 2 ** s.exponent, hit = s.files.filter((f) => f.length && damaged.some((i) =>
      f.offset < (i + 1) * step && f.offset + f.length > i * step));
    for (const f of hit.slice(0, 20)) errors.push(`   affected file: ${f.name}`);
    if (hit.length > 20) errors.push(`   … and ${hit.length - 20} more files`);
  }
}

function contents({ programs, languages }) {
  const states = { 0: 'present and verified by its creator', 1: 'unavailable', 2: 'present, unverified' };
  programs.forEach((p, i) => {
    const get = (t) => p.own.find((s) => s.type === t), check = (ok, message) => { if (!ok) errors.push(`program ${i}: ${message}`); };
    const control = get(3), state = get(10), signature = get(9), code = get(1);
    if (control) check(control.size === 0x4000, 'control.nacp is not 0x4000 bytes');
    if (code?.ok && code.files) check(code.npdm && code.files.some((f) => f.name === 'main'), 'main or main.npdm is missing from Code');
    if (state?.ok) {
      const [value, reason] = state.data;
      check(state.size === 2 && value <= 2 && reason <= 4 && (value === 1 || reason === 0), 'invalid signature state');
      check((value !== 1) === !!signature, 'the Signature section does not match the declared state');
      p.signature = states[value];
    }
    if (signature?.ok) {
      check(signature.size > 0x1a4, 'the Signature section is incomplete');
      if (code?.ok && code.npdm) check(signature.data.subarray(0x1a4).equals(code.npdm), 'main.npdm does not match the one in the signature');
    }
    const titled = [];
    let readable = true;
    for (const s of p.own.filter((x) => x.type === 11)) {
      if (!s.ok) { readable = false; continue; }
      const d = s.data;
      const title = d.length >= 8 ? d.readUInt16LE(0) : 0, author = d.length >= 8 ? d.readUInt16LE(2) : 0;
      if (d.length < 8 || 8 + title + author + d.readUInt32LE(4) !== d.length) {
        check(false, `language ${languages[s.language].label}: wrong lengths`);
        continue;
      }
      try {
        const name = text(d.subarray(8, 8 + title), 'title');
        text(d.subarray(8 + title, 8 + title + author), 'publisher');
        if (title) titled.push({ index: s.language, raw: languages[s.language].raw, name });
      } catch (error) { check(false, error.message); }
    }
    titled.sort((a, b) => a.raw - b.raw);
    if (readable) check(p.language === (titled[0]?.index ?? NONE16), 'the main language is not the first one with a title');
    p.title = titled[0]?.name;
  });
}

function identity(programs) {
  const order = (a, b) => a.type - b.type || (a.id < b.id ? -1 : a.id > b.id ? 1 : a.version - b.version);
  return sha(Buffer.concat([...programs].sort(order).map((p) => {
    const r = Buffer.alloc(112);
    r[0] = p.type; r.writeUInt32LE(p.version, 4); r.writeBigUInt64LE(p.id, 8);
    for (const t of [1, 2, 3]) p.own.find((s) => s.type === t)?.hash.copy(r, 0x10 + (t - 1) * 32);
    return r;
  }))).toString('hex');
}

function main() {
  console.log(`${path}  (${size(fileSize)})`);
  const pkg = structure();
  references(pkg);
  for (const s of pkg.sections) if (!SECTIONS[s.type]) warn(`${s.name}: unknown section; its content is ignored`);
  composition(pkg);
  console.log('Structure is valid. Checking the data…');

  const all = pkg.sections.reduce((sum, s) => sum + s.size, 0);
  let done = 0, shown = 0;
  for (const s of pkg.sections) content(s, (n) => {
    done += n;
    if (process.stderr.isTTY && Date.now() - shown > 200) {
      shown = Date.now();
      process.stderr.write(`\r  ${(done / all * 100).toFixed(1)}%  ${size(done)} of ${size(all)}   `);
    }
  });
  if (process.stderr.isTTY) process.stderr.write('\r\x1b[K');
  contents(pkg);

  pkg.programs.forEach((p, i) => {
    console.log(`\nProgram ${i}: ${PROGRAMS[p.type]}  ${hex(p.id)}  v${p.version}${p.title ? `  ${p.title}` : ''}`);
    for (const s of p.own) if (s.type !== 11 && s.type !== 10 && SECTIONS[s.type])
      console.log(`  ${SECTIONS[s.type].padEnd(10)} ${size(s.size).padStart(10)}${s.files ? `  ${s.files.length} files` : ''}`);
    const spoken = p.own.filter((s) => s.type === 11).map((s) => pkg.languages[s.language].label);
    if (spoken.length) console.log(`  Languages: ${spoken.join(', ')}`);
    if (p.signature) console.log(`  Signature: ${p.signature}`);
    if (listFiles) for (const s of p.own) for (const f of s.files ?? [])
      console.log(`    ${SECTIONS[s.type]}/${f.name}  ${f.length}`);
  });
  console.log(`\nBlocks: ${pkg.unique} stored, ${size(pkg.shared)} saved by deduplication`);
  if (!errors.length) console.log(`Identity: ${identity(pkg.programs)}`);
  if (pkg.programs.some((p) => p.parentId && p.parent === NONE32))
    warn('incomplete: the game that a program belongs to is not in the package');
}

let status = 0;
try {
  main();
} catch (error) {
  if (error instanceof Bad) errors.push(error.message);
  else { console.error(`\nCould not be checked: ${error.message}`); process.exit(2); }
}
for (const message of warnings) console.log(`Warning: ${message}`);
if (errors.length) {
  console.log(`\nINVALID:`);
  for (const message of errors.slice(0, 60)) console.log(`  ${message}`);
  if (errors.length > 60) console.log(`  … and ${errors.length - 60} more`);
  status = 1;
} else console.log('\nVALID');
process.exitCode = status;
