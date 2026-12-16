// Fastest Log Secret Redactor
//
// The three passes of the brief, in order, byte-for-byte:
//   (1) /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   (2) /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   (3) /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
//
// The input is valid UTF-8 and every character the patterns name is ASCII,
// so the program works on the latin1 view of the bytes (one byte is one
// char, bytes >= 128 are non-word exactly as \b without the u flag reads
// them) and writes the result back as latin1: every byte that is not part
// of a match survives unchanged.
//
// Passes 1 and 2 are anchored scans instead of whole-text regexes, which
// is where the time goes (the email regex backtracks over every word):
//   - keys: indexOf('k_') finds every possible key; the prefix before it
//     decides the start, the tail is consumed greedily, and a tail shorter
//     than 12 resumes the search right after the 'k_' so a key starting
//     inside a failed tail is still found.
//   - emails: indexOf('@') finds every possible email. For one '@', the
//     regex's leftmost local part is the maximal run of local characters
//     ending at the '@' (bounded by the end of the previous match and by
//     any [KEY] replacement, whose ']' is not a local character), and its
//     domain is decided by backtracking: the last dot in the maximal
//     domain run that is followed by at least two letters, with the
//     letter run taken greedily. That is exactly what the regex does.
// Key and email intervals are merged into one rebuilt string, then the
// card pass runs as one flat regex replace on it, so [EMAIL]/[KEY]
// brackets take part in the card word boundaries as the brief requires.

import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';

// Character classes as bit flags: 1 key tail, 2 email local, 4 email
// domain, 8 letter.
const CLS = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  const alpha = (i >= 65 && i <= 90) || (i >= 97 && i <= 122);
  const digit = i >= 48 && i <= 57;
  let c = 0;
  if (alpha || digit || i === 95 || i === 45) c |= 1; // [A-Za-z0-9_-]
  if (alpha || digit || i === 46 || i === 95 || i === 37 || i === 43 || i === 45) c |= 2; // [A-Za-z0-9._%+-]
  if (alpha || digit || i === 46 || i === 45) c |= 4; // [A-Za-z0-9.-]
  if (alpha) c |= 8;
  CLS[i] = c;
}

const inDir = process.env.MAKEFUN_INPUT_DIR ?? '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR ?? '/output';
const name = readdirSync(inDir).find((f) => f.endsWith('.in'));
const s = readFileSync(inDir + '/' + name, 'latin1');
const n = s.length;

// Pass 1: key intervals [start, end, start, end, ...].
const keys = [];
{
  let pos = 0;
  while (true) {
    const i = s.indexOf('k_', pos);
    if (i < 0) break;
    let start = -1;
    if (i >= 2 && s.charCodeAt(i - 2) === 109 && s.charCodeAt(i - 1) === 102) start = i - 2; // mfk_
    else if (i >= 1 && (s.charCodeAt(i - 1) === 115 || s.charCodeAt(i - 1) === 112)) start = i - 1; // sk_ / pk_
    if (start < 0) {
      pos = i + 2;
      continue;
    }
    let e = i + 2;
    while (e < n && CLS[s.charCodeAt(e)] & 1) e++;
    if (e - (i + 2) >= 12) {
      keys.push(start, e);
      pos = e;
    } else {
      pos = i + 2;
    }
  }
}

// Pass 2: email intervals, on the text with keys already replaced. A key
// interval acts as a blocker: no local or domain run crosses it, because
// in the replaced text it is '[KEY]' and neither bracket is a local or
// domain character, and no email match can include any part of it.
const emails = [];
{
  let pos = 0;
  let resume = 0;
  let ki = 0;
  let leftBound = 0;
  while (true) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    while (ki < keys.length && keys[ki + 1] <= at) {
      leftBound = keys[ki + 1];
      ki += 2;
    }
    const rightBound = ki < keys.length ? keys[ki] : n;
    let ls = at;
    const lb = resume > leftBound ? resume : leftBound;
    while (ls > lb && CLS[s.charCodeAt(ls - 1)] & 2) ls--;
    if (ls === at) {
      pos = at + 1;
      continue;
    }
    let de = at + 1;
    const db = rightBound < n ? rightBound : n;
    while (de < db && CLS[s.charCodeAt(de)] & 4) de++;
    // Backtracking, made direct: the regex tries the longest domain
    // first, so the winning dot is the last dot in the domain run that
    // still has two letters after it (and at least one domain character
    // before it); the letters after it are taken greedily.
    let p = -1;
    for (let q = de - 3; q > at + 1; q--) {
      if (s.charCodeAt(q) === 46 && CLS[s.charCodeAt(q + 1)] & 8 && CLS[s.charCodeAt(q + 2)] & 8) {
        p = q;
        break;
      }
    }
    if (p < 0) {
      pos = at + 1;
      continue;
    }
    let e = p + 3;
    while (e < de && CLS[s.charCodeAt(e)] & 8) e++;
    emails.push(ls, e);
    resume = e;
    pos = e;
  }
}

// Rebuild once with both interval lists merged in order.
let text = s;
if (keys.length > 0 || emails.length > 0) {
  const parts = [];
  let last = 0;
  let i = 0;
  let j = 0;
  while (i < keys.length && j < emails.length) {
    if (keys[i] < emails[j]) {
      parts.push(s.slice(last, keys[i]), '[KEY]');
      last = keys[i + 1];
      i += 2;
    } else {
      parts.push(s.slice(last, emails[j]), '[EMAIL]');
      last = emails[j + 1];
      j += 2;
    }
  }
  while (i < keys.length) {
    parts.push(s.slice(last, keys[i]), '[KEY]');
    last = keys[i + 1];
    i += 2;
  }
  while (j < emails.length) {
    parts.push(s.slice(last, emails[j]), '[EMAIL]');
    last = emails[j + 1];
    j += 2;
  }
  parts.push(s.slice(last));
  text = parts.join('');
}

// Pass 3: cards. The flat pattern is the brief's grouped pattern with the
// groups written out and each \d{4} unrolled to \d\d\d\d, which the
// regex engine scans measurably faster than the counted form; each
// optional gap is forced (a '-' or ' ' after a group can only be the
// gap, since the next group must start with a digit), so the matches
// are the same.
const out = text.replace(/\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g, '[CARD]');

mkdirSync(outDir, { recursive: true });
writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', Buffer.from(out, 'latin1'));
