// Last-Line Deduper: keep the last copy of every distinct line, in order.
//
// One backward walk over the raw bytes. Walking from the end, the first
// time a line is met is its last occurrence, so a line is kept exactly
// when it is not yet in the table; kept ranges are collected in reverse
// and copied out back-to-front, which restores input order.
//
// Lines of up to 6 bytes pack exactly into one float64 key
// (6 bytes + length < 2^51), so table hits for them are proof of
// equality with no byte compare. Longer lines key on a 32-bit FNV-1a
// hash (stored negated) and a hash hit is always verified byte for
// byte against the stored first-met copy, so hash collisions between
// different lines can never merge them. The table is open addressing
// with linear probing and doubles (rehashing from the stored hash)
// before it can fill, whatever the distinct-line count turns out to be.
import { readFileSync, writeFileSync, readdirSync } from "node:fs";

const name = readdirSync("/input")[0];
const b = readFileSync("/input/" + name);
const n = b.length;

let cap = 1024;
while (cap * 8 < n) cap *= 2;
let keys = new Float64Array(cap); // 0 = empty, >0 packed short, <0 -(hash+2)
let slot = new Int32Array(cap); // short: its hash (for rehash); long: start offset
let mask = cap - 1;

let starts = new Int32Array(Math.max(1024, n >> 4));
let ends = new Int32Array(starts.length);
let kc = 0;
let total = 0;

let end = n - 1; // index of the LF ending the current line
let key = 0; // packed bytes of the current line, last char most significant
let len = 0;
let h = 2166136261 | 0;

for (let i = n - 2; i >= -1; i--) {
  const c = i < 0 ? 10 : b[i];
  if (c !== 10) {
    key = key * 256 + c;
    h = Math.imul(h ^ c, 16777619);
    len++;
    continue;
  }
  const s = i + 1;
  const k = len <= 6 ? key * 8 + len + 1 : -((h >>> 0) + 2);
  let idx = (h ^ (h >>> 13)) & mask;
  for (;;) {
    const ek = keys[idx];
    if (ek === 0) {
      if (kc > cap * 0.7) {
        const ok = keys;
        const os = slot;
        cap *= 2;
        keys = new Float64Array(cap);
        slot = new Int32Array(cap);
        mask = cap - 1;
        for (let j = 0; j < ok.length; j++) {
          const v = ok[j];
          if (v !== 0) {
            const hh = v > 0 ? os[j] : -v - 2;
            let x = (hh ^ (hh >>> 13)) & mask;
            while (keys[x] !== 0) x = (x + 1) & mask;
            keys[x] = v;
            slot[x] = os[j];
          }
        }
        idx = (h ^ (h >>> 13)) & mask;
        continue;
      }
      keys[idx] = k;
      slot[idx] = len <= 6 ? h : s;
      if (kc === starts.length) {
        const ns = new Int32Array(kc * 2);
        const ne = new Int32Array(kc * 2);
        ns.set(starts);
        ne.set(ends);
        starts = ns;
        ends = ne;
      }
      starts[kc] = s;
      ends[kc++] = end;
      total += len + 1;
      break;
    }
    if (ek === k) {
      if (len <= 6) break; // packed key equality is byte equality
      const os = slot[idx];
      const oe = b.indexOf(10, os);
      if (oe - os === len) {
        let eq = true;
        for (let j = 0; j < len; j++) {
          if (b[os + j] !== b[s + j]) {
            eq = false;
            break;
          }
        }
        if (eq) break;
      }
    }
    idx = (idx + 1) & mask;
  }
  end = i;
  key = 0;
  len = 0;
  h = 2166136261 | 0;
}

const out = Buffer.allocUnsafe(total);
let o = 0;
for (let j = kc - 1; j >= 0; j--) {
  const s = starts[j];
  const e = ends[j] + 1;
  if (e - s <= 12) {
    for (let p = s; p < e; p++) out[o++] = b[p];
  } else {
    b.copy(out, o, s, e);
    o += e - s;
  }
}
writeFileSync("/output/" + name.slice(0, -3) + ".out", out);
