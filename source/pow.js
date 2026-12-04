'use strict';
// The Argon2id proof-of-work search (secure-notes docs/pow-spec.md §4), shared by the service
// worker and the content script: `rounds` distinct 8-byte nonces whose Argon2id(nonce, salt) tags
// start with `bits` zero bits, concatenated.
async function solvePowNonces(salt, { bits, rounds, m, t, p, expiresAt }) {
  const opts = { m, t, p, tagLength: 32, maxMemoryKib: m };
  const out = new Uint8Array(rounds * 8);
  let found = 0;
  let counter = 0;
  try {
    while (found < rounds) {
      const nonce = new Uint8Array(8);
      const nv = new DataView(nonce.buffer);
      nv.setUint32(0, counter >>> 0, true);
      nv.setUint32(4, Math.floor(counter / 0x100000000) >>> 0, true);
      counter++;
      if (hasLeadingZeroBits(SecNoteArgon2.argon2id(nonce, salt, opts), bits)) out.set(nonce, 8 * found++);
      // One evaluation takes ~15 ms at 4 MiB: yield so the worker or the page stays responsive.
      if (counter % 4 === 0) {
        if (Date.now() >= expiresAt * 1000) throw new Error('PoW challenge expired');
        await new Promise(r => setTimeout(r, 0));
      }
    }
  } finally {
    SecNoteArgon2.releaseMemory();
  }
  return out;
}

function hasLeadingZeroBits(bytes, bits) {
  const full = bits >> 3;
  const rem = bits & 7;
  for (let i = 0; i < full; i++) if (bytes[i] !== 0) return false;
  if (rem === 0) return true;
  return (bytes[full] & (0xff << (8 - rem))) === 0;
}
