/**
 * zfo-reader — reads Czech data box messages (datová zpráva, .zfo) and delivery notes (doručenka).
 *
 * A .zfo file is a CMS/PKCS#7 SignedData envelope (DER or BER, sometimes base64) that wraps
 * an ISDS XML document. Attachments are inside the XML as base64 (dmEncodedContent) or XML (dmXMLContent).
 *
 * No dependencies. Works in browsers and Node.js 18+.
 * @module zfo-reader
 */

export class ZfoError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'ZfoError';
    this.code = code;
  }
}

// ------------------------------------------------------------------ bytes and text
function toBytes(input) {
  if (input instanceof Uint8Array) return input.constructor === Uint8Array ? input : new Uint8Array(input.buffer, input.byteOffset, input.byteLength); // Buffer -> plain view
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  throw new TypeError('Expected a Uint8Array, ArrayBuffer or Buffer');
}
const utf8 = (bytes) => new TextDecoder('utf-8').decode(bytes);

function hex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  return s.toUpperCase();
}
function equalBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

const B64 = (() => {
  const t = new Int16Array(256).fill(-1);
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < abc.length; i++) t[abc.charCodeAt(i)] = i;
  t[45] = 62; // '-' base64url
  t[95] = 63; // '_'
  return t;
})();

/** Decodes base64, ignoring whitespace and line breaks. */
export function base64ToBytes(str) {
  const out = new Uint8Array(Math.floor((str.length * 3) / 4) + 3);
  let o = 0, acc = 0, bits = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c === 61) break; // '='
    const v = c < 256 ? B64[c] : -1;
    if (v < 0) continue;
    acc = ((acc << 6) | v) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return out.subarray(0, o);
}

// ------------------------------------------------------------------ ASN.1 BER/DER
function readNode(b, pos, limit) {
  if (pos + 2 > limit) throw new ZfoError('asn1', 'Unexpected end of data');
  const hdr = pos;
  const t = b[pos++];
  const node = { cls: t >> 6, constructed: (t & 0x20) !== 0, num: t & 0x1f, hdr };
  if (node.num === 0x1f) {
    let n = 0, c;
    do {
      if (pos >= limit) throw new ZfoError('asn1', 'Damaged tag');
      c = b[pos++];
      n = n * 128 + (c & 0x7f);
    } while (c & 0x80);
    node.num = n;
  }
  if (pos >= limit) throw new ZfoError('asn1', 'Missing length');
  const l = b[pos++];
  if (l === 0x80) {
    if (!node.constructed) throw new ZfoError('asn1', 'Indefinite length on a primitive type');
    node.start = pos;
    node.children = [];
    let p = pos;
    for (;;) {
      if (p + 2 > limit) throw new ZfoError('asn1', 'Missing end-of-contents');
      if (b[p] === 0 && b[p + 1] === 0) { node.end = p; node.next = p + 2; break; }
      const ch = readNode(b, p, limit);
      node.children.push(ch);
      p = ch.next;
    }
    return node;
  }
  let len = l;
  if (l & 0x80) {
    const n = l & 0x7f;
    if (n > 6) throw new ZfoError('asn1', 'Length too long');
    len = 0;
    for (let i = 0; i < n; i++) {
      if (pos >= limit) throw new ZfoError('asn1', 'Missing length');
      len = len * 256 + b[pos++];
    }
  }
  node.start = pos;
  node.end = pos + len;
  node.next = node.end;
  if (node.end > limit) throw new ZfoError('asn1', 'Length exceeds data');
  if (node.constructed) {
    node.children = [];
    let p = pos;
    while (p < node.end) {
      const ch = readNode(b, p, node.end);
      node.children.push(ch);
      p = ch.next;
    }
  }
  return node;
}

/** Content octets (joins the parts of a constructed OCTET STRING). */
function contentOf(b, node) {
  if (!node.constructed) return b.subarray(node.start, node.end);
  const parts = node.children.map((c) => contentOf(b, c));
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const rawOf = (b, node) => b.subarray(node.hdr, node.next);
const isUniv = (node, num) => node && node.cls === 0 && node.num === num;
const isCtx = (node, num) => node && node.cls === 2 && node.num === num;

function decodeOid(bytes) {
  const parts = [];
  let v = 0;
  for (let i = 0; i < bytes.length; i++) {
    v = v * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      if (parts.length === 0) {
        const f = v < 80 ? Math.floor(v / 40) : 2;
        parts.push(f, v - f * 40);
      } else parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}
function oidOf(b, node) {
  if (!isUniv(node, 6)) throw new ZfoError('asn1', 'OID expected');
  return decodeOid(b.subarray(node.start, node.end));
}

function decodeString(b, node) {
  const c = contentOf(b, node);
  switch (node.num) {
    case 30: { // BMPString (UTF-16BE)
      let s = '';
      for (let i = 0; i + 1 < c.length; i += 2) s += String.fromCharCode((c[i] << 8) | c[i + 1]);
      return s;
    }
    case 28: { // UniversalString (UTF-32BE)
      let s = '';
      for (let i = 0; i + 3 < c.length; i += 4) s += String.fromCodePoint(((c[i] << 24) | (c[i + 1] << 16) | (c[i + 2] << 8) | c[i + 3]) >>> 0);
      return s;
    }
    case 20: case 19: case 22: case 26: // T61, Printable, IA5, Visible
      try { return new TextDecoder('utf-8', { fatal: true }).decode(c); } catch (_) { return new TextDecoder('latin1').decode(c); }
    default:
      return utf8(c);
  }
}

function buildDate(y, mo, d, h, mi, s, frac, zone) {
  let ms = Date.UTC(y, +mo - 1, +d, +h, +mi, +s);
  if (frac) ms += Math.round(parseFloat('0' + frac.replace(',', '.')) * 1000);
  if (zone && zone !== 'Z') {
    const sign = zone[0] === '-' ? -1 : 1;
    ms -= sign * (+zone.slice(1, 3) * 60 + +zone.slice(3, 5)) * 60000;
  }
  return new Date(ms);
}
function decodeTime(b, node) {
  const s = utf8(contentOf(b, node));
  let m;
  if (node.num === 23) { // UTCTime
    m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?(Z|[+-]\d{4})?$/.exec(s);
    if (!m) return null;
    const yy = +m[1];
    return buildDate(yy < 50 ? 2000 + yy : 1900 + yy, m[2], m[3], m[4], m[5], m[6] || '0', '', m[7]);
  }
  m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)?(\d\d)?([.,]\d+)?(Z|[+-]\d{4})?$/.exec(s); // GeneralizedTime
  if (!m) return null;
  return buildDate(+m[1], m[2], m[3], m[4], m[5] || '0', m[6] || '0', m[7] || '', m[8]);
}
function intHex(b, node) {
  let c = b.subarray(node.start, node.end);
  while (c.length > 1 && c[0] === 0) c = c.subarray(1);
  return hex(c);
}
function intValue(b, node) {
  let v = 0;
  for (let i = node.start; i < node.end; i++) v = v * 256 + b[i];
  return v;
}

// ------------------------------------------------------------------ OIDs
const OID = {
  signedData: '1.2.840.113549.1.7.2',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  messageDigest: '1.2.840.113549.1.9.4',
  signingTime: '1.2.840.113549.1.9.5',
  timeStampToken: '1.2.840.113549.1.9.16.2.14',
  ski: '2.5.29.14',
};
const NAME_OIDS = {
  '2.5.4.3': 'CN', '2.5.4.4': 'SN', '2.5.4.42': 'G', '2.5.4.5': 'serialNumber',
  '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.9': 'street',
  '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.12': 'T', '2.5.4.97': 'organizationIdentifier',
  '1.2.840.113549.1.9.1': 'E', '0.9.2342.19200300.100.1.25': 'DC',
};
const HASH_OIDS = {
  '1.3.14.3.2.26': 'SHA-1',
  '2.16.840.1.101.3.4.2.1': 'SHA-256',
  '2.16.840.1.101.3.4.2.2': 'SHA-384',
  '2.16.840.1.101.3.4.2.3': 'SHA-512',
};
const SIG_OIDS = {
  '1.2.840.113549.1.1.1': { kind: 'RSA' },
  '1.2.840.113549.1.1.5': { kind: 'RSA', hash: 'SHA-1' },
  '1.2.840.113549.1.1.11': { kind: 'RSA', hash: 'SHA-256' },
  '1.2.840.113549.1.1.12': { kind: 'RSA', hash: 'SHA-384' },
  '1.2.840.113549.1.1.13': { kind: 'RSA', hash: 'SHA-512' },
  '1.2.840.113549.1.1.10': { kind: 'PSS' },
  '1.2.840.10045.2.1': { kind: 'EC' },
  '1.2.840.10045.4.1': { kind: 'EC', hash: 'SHA-1' },
  '1.2.840.10045.4.3.2': { kind: 'EC', hash: 'SHA-256' },
  '1.2.840.10045.4.3.3': { kind: 'EC', hash: 'SHA-384' },
  '1.2.840.10045.4.3.4': { kind: 'EC', hash: 'SHA-512' },
};
const CURVES = {
  '1.2.840.10045.3.1.7': { name: 'P-256', size: 32 },
  '1.3.132.0.34': { name: 'P-384', size: 48 },
  '1.3.132.0.35': { name: 'P-521', size: 66 },
};

// ------------------------------------------------------------------ X.509 and CMS
function parseName(b, node) {
  const parts = [];
  for (const rdn of node.children || []) {
    for (const atv of rdn.children || []) {
      const oid = oidOf(b, atv.children[0]);
      parts.push({ oid, key: NAME_OIDS[oid] || oid, value: decodeString(b, atv.children[1]) });
    }
  }
  return parts;
}
const nameToString = (parts) => parts.map((p) => p.key + '=' + p.value).join(', ');
const nameGet = (parts, key) => { const p = parts.find((x) => x.key === key); return p ? p.value : ''; };

function parseCertificate(b, node) {
  const tbs = node.children[0];
  let i = 0;
  if (isCtx(tbs.children[0], 0)) i++; // version
  const serialNode = tbs.children[i++];
  i++; // signature algorithm
  const issuerNode = tbs.children[i++];
  const validity = tbs.children[i++];
  const subjectNode = tbs.children[i++];
  const spkiNode = tbs.children[i++];
  let ski = null;
  for (let j = i; j < tbs.children.length; j++) {
    const c = tbs.children[j];
    if (isCtx(c, 3) && c.children && c.children[0]) {
      for (const ext of c.children[0].children) {
        try {
          if (oidOf(b, ext.children[0]) === OID.ski) {
            const val = ext.children[ext.children.length - 1];
            ski = hex(contentOf(b, readNode(b, val.start, val.end)));
          }
        } catch (_) { /* ignore unknown extension encodings */ }
      }
    }
  }
  const subject = parseName(b, subjectNode);
  const issuer = parseName(b, issuerNode);
  const algParams = spkiNode.children[0].children[1];
  const cert = {
    subject: nameToString(subject),
    issuer: nameToString(issuer),
    commonName: nameGet(subject, 'CN'),
    organization: nameGet(subject, 'O'),
    issuerCommonName: nameGet(issuer, 'CN'),
    serialNumber: intHex(b, serialNode),
    notBefore: decodeTime(b, validity.children[0]),
    notAfter: decodeTime(b, validity.children[1]),
    der: rawOf(b, node),
  };
  // internal fields used for signature checks (not enumerable, keeps JSON output small)
  Object.defineProperties(cert, {
    issuerDer: { value: rawOf(b, issuerNode) },
    spki: { value: rawOf(b, spkiNode) },
    curve: { value: algParams && isUniv(algParams, 6) ? oidOf(b, algParams) : null },
    ski: { value: ski },
  });
  return cert;
}

const parseAlgId = (b, node) => ({ oid: oidOf(b, node.children[0]), params: node.children[1] || null });

function pssParams(b, params) {
  let hash = 'SHA-1', salt = 20;
  if (params && params.children) {
    for (const c of params.children) {
      if (isCtx(c, 0)) hash = HASH_OIDS[oidOf(b, c.children[0].children[0])] || hash;
      if (isCtx(c, 2)) salt = intValue(b, c.children[0]);
    }
  }
  return { hash, salt };
}

function parseSignerInfo(b, node, certs) {
  let i = 0;
  i++; // version
  const sid = node.children[i++];
  const digestAlg = parseAlgId(b, node.children[i++]);
  let signedAttrsNode = null;
  if (isCtx(node.children[i], 0)) signedAttrsNode = node.children[i++];
  const sigAlg = parseAlgId(b, node.children[i++]);
  const signature = contentOf(b, node.children[i++]);
  let unsignedAttrsNode = null;
  if (isCtx(node.children[i], 1)) unsignedAttrsNode = node.children[i++];

  let cert = null;
  if (isUniv(sid, 16)) {
    const issuerDer = rawOf(b, sid.children[0]);
    const serial = intHex(b, sid.children[1]);
    cert = certs.find((c) => c.serialNumber === serial && equalBytes(c.issuerDer, issuerDer)) ||
      certs.find((c) => c.serialNumber === serial) || null;
  } else if (isCtx(sid, 0)) {
    const ski = hex(contentOf(b, sid));
    cert = certs.find((c) => c.ski === ski) || null;
  }
  const info = {
    digestAlgorithm: HASH_OIDS[digestAlg.oid] || digestAlg.oid,
    signatureAlgorithm: sigAlg.oid,
    pss: sigAlg.oid === '1.2.840.113549.1.1.10' ? pssParams(b, sigAlg.params) : null,
    signature,
    certificate: cert,
    signedAttrsDer: null,
    messageDigest: null,
    signingTime: null,
    timestamp: null,
  };
  if (signedAttrsNode) {
    // signed attributes are verified in their SET OF (0x31) encoding
    const der = new Uint8Array(rawOf(b, signedAttrsNode));
    der[0] = 0x31;
    info.signedAttrsDer = der;
    for (const a of signedAttrsNode.children || []) {
      const oid = oidOf(b, a.children[0]);
      const v = (a.children[1].children || [])[0];
      if (!v) continue;
      if (oid === OID.messageDigest) info.messageDigest = contentOf(b, v);
      if (oid === OID.signingTime) info.signingTime = decodeTime(b, v);
    }
  }
  if (unsignedAttrsNode) {
    for (const a of unsignedAttrsNode.children || []) {
      const v = (a.children[1].children || [])[0];
      if (v && oidOf(b, a.children[0]) === OID.timeStampToken) {
        try { info.timestamp = parseTimestampToken(rawOf(b, v)); } catch (_) { /* ignore broken token */ }
      }
    }
  }
  return info;
}

/** Parses CMS/PKCS#7 SignedData. */
function parseCms(bytes) {
  const b = toBytes(bytes);
  const ci = readNode(b, 0, b.length);
  if (!isUniv(ci, 16) || !ci.children || ci.children.length < 2) throw new ZfoError('not-cms', 'Not a signed message (CMS)');
  const type = oidOf(b, ci.children[0]);
  if (type !== OID.signedData) throw new ZfoError('not-cms', 'Unsupported CMS content type: ' + type);
  const sd = ci.children[1].children[0];
  let i = 2; // skip version, digestAlgorithms
  const encap = sd.children[i++];
  const eContentType = oidOf(b, encap.children[0]);
  let eContent = null;
  if (encap.children[1]) {
    const wrapper = encap.children[1]; // [0] EXPLICIT
    eContent = wrapper.children && wrapper.children[0] ? contentOf(b, wrapper.children[0]) : contentOf(b, wrapper);
  }
  const certs = [];
  while (i < sd.children.length && sd.children[i].cls === 2) {
    const n = sd.children[i++];
    if (n.num === 0) {
      for (const c of n.children || []) {
        if (isUniv(c, 16)) { try { certs.push(parseCertificate(b, c)); } catch (_) { /* unknown certificate format */ } }
      }
    }
  }
  const signers = [];
  const siSet = sd.children[i];
  if (siSet && siSet.children) for (const si of siSet.children) signers.push(parseSignerInfo(b, si, certs));
  return { eContentType, eContent, certificates: certs, signers };
}

/** RFC 3161 time-stamp token → time, serial number, issuing authority. */
function parseTimestampToken(bytes) {
  const cms = parseCms(bytes);
  if (cms.eContentType !== OID.tstInfo || !cms.eContent) throw new ZfoError('tst', 'Not a time-stamp token');
  const b = cms.eContent;
  const tst = readNode(b, 0, b.length);
  const imprint = tst.children[2];
  const signer = cms.signers[0];
  const out = {
    time: decodeTime(b, tst.children[4]),
    serialNumber: intHex(b, tst.children[3]),
    hashAlgorithm: HASH_OIDS[oidOf(b, imprint.children[0].children[0])] || null,
    hash: hex(contentOf(b, imprint.children[1])),
    authority: signer && signer.certificate ? signer.certificate.commonName || signer.certificate.subject : '',
    certificate: signer ? signer.certificate : null,
  };
  Object.defineProperty(out, 'cms', { value: cms });
  return out;
}

// ------------------------------------------------------------------ integrity check (WebCrypto)
async function getSubtle() {
  if (globalThis.crypto && globalThis.crypto.subtle) return globalThis.crypto.subtle;
  try {
    // Node.js 18 has no global WebCrypto; the specifier is built at runtime so bundlers skip it
    const m = await import(/* @vite-ignore */ 'node:' + 'crypto');
    return (m.webcrypto && m.webcrypto.subtle) || null;
  } catch (_) {
    return null;
  }
}

function ecdsaDerToRaw(sig, size) {
  const n = readNode(sig, 0, sig.length);
  const out = new Uint8Array(size * 2);
  [0, 1].forEach((k) => {
    let v = sig.subarray(n.children[k].start, n.children[k].end);
    while (v.length > size && v[0] === 0) v = v.subarray(1);
    out.set(v, size * (k + 1) - v.length);
  });
  return out;
}

/**
 * (1) content digest equals the signed digest, (2) the signature matches the public key
 * of the certificate inside the file. Certificate trust, validity and revocation are NOT checked.
 */
async function verifySigner(cms, signer) {
  const res = { digestOk: null, signatureOk: null, reason: '' };
  const subtle = await getSubtle();
  if (!subtle) { res.reason = 'no-webcrypto'; return res; }
  if (!signer.certificate) { res.reason = 'no-certificate'; return res; }
  const hash = signer.digestAlgorithm;
  if (!/^SHA-/.test(hash)) { res.reason = 'unsupported-hash'; return res; }
  let data;
  if (signer.signedAttrsDer) {
    if (signer.messageDigest && cms.eContent) {
      const d = new Uint8Array(await subtle.digest(hash, cms.eContent));
      res.digestOk = equalBytes(d, signer.messageDigest);
    }
    data = signer.signedAttrsDer;
  } else {
    data = cms.eContent;
  }
  if (!data) { res.reason = 'no-content'; return res; }
  const sig = SIG_OIDS[signer.signatureAlgorithm];
  const cert = signer.certificate;
  try {
    if (sig && sig.kind === 'RSA') {
      const key = await subtle.importKey('spki', cert.spki, { name: 'RSASSA-PKCS1-v1_5', hash: sig.hash || hash }, false, ['verify']);
      res.signatureOk = await subtle.verify('RSASSA-PKCS1-v1_5', key, signer.signature, data);
    } else if (sig && sig.kind === 'PSS') {
      const p = signer.pss || { hash: 'SHA-1', salt: 20 };
      const key = await subtle.importKey('spki', cert.spki, { name: 'RSA-PSS', hash: p.hash }, false, ['verify']);
      res.signatureOk = await subtle.verify({ name: 'RSA-PSS', saltLength: p.salt }, key, signer.signature, data);
    } else if (sig && sig.kind === 'EC') {
      const curve = CURVES[cert.curve];
      if (!curve) { res.reason = 'unsupported-curve'; return res; }
      const key = await subtle.importKey('spki', cert.spki, { name: 'ECDSA', namedCurve: curve.name }, false, ['verify']);
      res.signatureOk = await subtle.verify({ name: 'ECDSA', hash: sig.hash || hash }, key, ecdsaDerToRaw(signer.signature, curve.size), data);
    } else {
      res.reason = 'unsupported-algorithm';
    }
  } catch (_) {
    res.reason = 'verify-error';
    res.signatureOk = null;
  }
  return res;
}

// ------------------------------------------------------------------ small XML parser (no DTD; namespaces ignored)
const ENT = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };
function decodeEntities(s) {
  if (s.indexOf('&') < 0) return s;
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (m, e) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      try { return String.fromCodePoint(cp); } catch (_) { return m; }
    }
    return Object.prototype.hasOwnProperty.call(ENT, e) ? ENT[e] : m;
  });
}
const localName = (n) => { const i = n.indexOf(':'); return i >= 0 ? n.slice(i + 1) : n; };

function parseXml(str) {
  const holder = { name: '#document', local: '#document', attrs: {}, children: [], text: '' };
  const stack = [holder];
  let pos = 0;
  const len = str.length;
  if (str.charCodeAt(0) === 0xfeff) pos = 1;
  const attrRe = /([^\s=/>]+)\s*=\s*("([^"]*)"|'([^']*)')/g;
  while (pos < len) {
    const lt = str.indexOf('<', pos);
    const cur = stack[stack.length - 1];
    if (lt < 0) { cur.text += decodeEntities(str.slice(pos)); break; }
    if (lt > pos) cur.text += decodeEntities(str.slice(pos, lt));
    if (str.startsWith('<?', lt)) {
      const e = str.indexOf('?>', lt);
      if (e < 0) throw new ZfoError('xml', 'Unterminated processing instruction');
      pos = e + 2;
    } else if (str.startsWith('<!--', lt)) {
      const e = str.indexOf('-->', lt);
      if (e < 0) throw new ZfoError('xml', 'Unterminated comment');
      pos = e + 3;
    } else if (str.startsWith('<![CDATA[', lt)) {
      const e = str.indexOf(']]>', lt);
      if (e < 0) throw new ZfoError('xml', 'Unterminated CDATA');
      cur.text += str.slice(lt + 9, e);
      pos = e + 3;
    } else if (str.startsWith('<!', lt)) {
      // DOCTYPE and similar are skipped (entities are never expanded)
      const e = str.indexOf('>', lt);
      if (e < 0) throw new ZfoError('xml', 'Unterminated declaration');
      pos = e + 1;
    } else if (str[lt + 1] === '/') {
      const e = str.indexOf('>', lt);
      if (e < 0) throw new ZfoError('xml', 'Unterminated tag');
      const name = str.slice(lt + 2, e).trim();
      const el = stack.pop();
      if (!el || el.name !== name || stack.length === 0) throw new ZfoError('xml', 'Mismatched closing tag </' + name + '>');
      el.innerEnd = lt;
      pos = e + 1;
    } else {
      let e = lt + 1, q = 0;
      while (e < len) {
        const ch = str.charCodeAt(e);
        if (q) { if (ch === q) q = 0; } else if (ch === 34 || ch === 39) q = ch; else if (ch === 62) break;
        e++;
      }
      if (e >= len) throw new ZfoError('xml', 'Unterminated tag');
      let body = str.slice(lt + 1, e);
      const selfClose = body.endsWith('/');
      if (selfClose) body = body.slice(0, -1);
      const m = /^[^\s/>]+/.exec(body);
      if (!m) throw new ZfoError('xml', 'Invalid tag name');
      const el = { name: m[0], local: localName(m[0]), attrs: {}, children: [], text: '', parent: cur, innerStart: e + 1 };
      attrRe.lastIndex = m[0].length;
      let a;
      while ((a = attrRe.exec(body))) {
        const v = decodeEntities(a[3] !== undefined ? a[3] : a[4]);
        el.attrs[a[1]] = v;
        el.attrs[localName(a[1])] = v;
      }
      cur.children.push(el);
      if (selfClose) el.innerEnd = el.innerStart;
      else stack.push(el);
      pos = e + 1;
    }
  }
  if (stack.length !== 1) throw new ZfoError('xml', 'Unclosed element <' + stack[stack.length - 1].name + '>');
  const root = holder.children[0];
  if (!root) throw new ZfoError('xml', 'Empty XML');
  root.source = str;
  return root;
}
function findAll(el, local, out = []) {
  for (const c of el.children) {
    if (c.local === local) out.push(c);
    findAll(c, local, out);
  }
  return out;
}
function find(el, local) {
  if (!el) return null;
  for (const c of el.children) {
    if (c.local === local) return c;
    const r = find(c, local);
    if (r) return r;
  }
  return null;
}
const child = (el, local) => (el ? el.children.find((c) => c.local === local) || null : null);
const textOf = (el) => (el ? el.text.trim() : '');

// ------------------------------------------------------------------ code lists
/** dmMessageStatus values (ISDS). */
export const MESSAGE_STATUS = {
  1: { en: 'Message submitted', cs: 'Zpráva byla podána' },
  2: { en: 'Message time-stamped', cs: 'Zpráva dostala časové razítko' },
  3: { en: 'Message failed antivirus check', cs: 'Zpráva neprošla antivirovou kontrolou' },
  4: { en: 'Delivered to the recipient’s box', cs: 'Zpráva dodána do schránky adresáta' },
  5: { en: 'Deemed delivered (10 days passed)', cs: 'Doručena fikcí (uplynulo 10 dní)' },
  6: { en: 'Delivered (recipient logged in)', cs: 'Doručena přihlášením' },
  7: { en: 'Message read', cs: 'Zpráva byla přečtena' },
  8: { en: 'Undeliverable', cs: 'Zpráva nemohla být doručena' },
  9: { en: 'Message content deleted', cs: 'Obsah zprávy byl smazán' },
  10: { en: 'Stored in the Data Vault', cs: 'Zpráva je v Datovém trezoru' },
};
/** dmFileMetaType values. */
export const FILE_META = {
  main: { en: 'Main document', cs: 'Hlavní dokument' },
  enclosure: { en: 'Attachment', cs: 'Příloha' },
  signature: { en: 'Signature', cs: 'Podpis' },
  meta: { en: 'Metadata', cs: 'Metadata' },
};

// ------------------------------------------------------------------ ISDS message / delivery info
const DM_FIELDS = [
  'dmID', 'dbIDSender', 'dmSender', 'dmSenderAddress', 'dmSenderType', 'dmSenderOrgUnit', 'dmSenderOrgUnitNum',
  'dbIDRecipient', 'dmRecipient', 'dmRecipientAddress', 'dmRecipientOrgUnit', 'dmRecipientOrgUnitNum', 'dmAmbiguousRecipient',
  'dmToHands', 'dmAnnotation', 'dmRecipientRefNumber', 'dmSenderRefNumber', 'dmRecipientIdent', 'dmSenderIdent',
  'dmLegalTitleLaw', 'dmLegalTitleYear', 'dmLegalTitleSect', 'dmLegalTitlePar', 'dmLegalTitlePoint',
  'dmPersonalDelivery', 'dmAllowSubstDelivery', 'dmOVM', 'dmPublishOwnID',
];
const ENV_FIELDS = ['dmDeliveryTime', 'dmAcceptanceTime', 'dmMessageStatus', 'dmAttachmentSize', 'dmType'];
const ROOTS_DELIVERY = ['dmDelivery', 'GetDeliveryInfoResponse', 'SignedDeliveryInfo'];

/** Detects the real content type from the first bytes. */
export function sniff(bytes) {
  if (!bytes || bytes.length < 4) return '';
  const s = String.fromCharCode.apply(null, bytes.subarray(0, Math.min(8, bytes.length)));
  if (s.startsWith('%PDF')) return 'application/pdf';
  if (bytes[0] === 0x89 && s.slice(1, 4) === 'PNG') return 'image/png';
  if (bytes[0] === 0xff && bytes[1] === 0xd8) return 'image/jpeg';
  if (s.startsWith('GIF8')) return 'image/gif';
  if (s.startsWith('PK')) return 'application/zip';
  if (/^(II\*\0|MM\0\*)/.test(s)) return 'image/tiff';
  if (s.startsWith('<?xml') || s.charAt(0) === '<' || (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf && bytes[3] === 0x3c)) return 'text/xml';
  return '';
}

const bool = (v) => (v === 'true' || v === '1' ? true : v === 'false' || v === '0' ? false : null);

function parseIsdsXml(xmlStr) {
  const root = parseXml(xmlStr);
  const dm = root.local === 'dmDm' ? root : find(root, 'dmDm');
  if (!dm) throw new ZfoError('not-isds', 'No data message found (dmDm element missing)');
  const envelope = dm.parent && dm.parent.local !== '#document' ? dm.parent : root;
  const isDelivery = ROOTS_DELIVERY.indexOf(root.local) >= 0 || envelope.local === 'dmDelivery' || !!find(root, 'dmEvents');

  const f = {};
  for (const k of DM_FIELDS) { const e = child(dm, k); if (e) f[k] = textOf(e); }
  for (const k of ENV_FIELDS) {
    const e = child(envelope, k);
    if (e) f[k] = textOf(e);
    else if (envelope.attrs[k] !== undefined) f[k] = envelope.attrs[k];
    else if (dm.attrs[k] !== undefined) f[k] = dm.attrs[k];
  }
  for (const k of Object.keys(dm.attrs)) if (k.indexOf(':') < 0 && f[k] === undefined) f[k] = dm.attrs[k];

  const hashEl = child(envelope, 'dmHash');
  const qtsEl = child(envelope, 'dmQTimestamp');
  let qualifiedTimestamp = null;
  if (qtsEl && textOf(qtsEl)) {
    try { qualifiedTimestamp = parseTimestampToken(base64ToBytes(textOf(qtsEl))); } catch (_) { qualifiedTimestamp = { error: 'unreadable' }; }
  }

  const attachments = [];
  for (const el of findAll(dm, 'dmFile')) {
    const enc = child(el, 'dmEncodedContent');
    const xmlc = child(el, 'dmXMLContent');
    let storage = 'missing', data = null;
    if (enc) {
      storage = 'base64';
      data = base64ToBytes(enc.text);
    } else if (xmlc) {
      storage = 'xml';
      const inner = root.source.slice(xmlc.innerStart, xmlc.innerEnd).trim();
      data = new TextEncoder().encode(inner.startsWith('<') && !inner.startsWith('<?xml') ? '<?xml version="1.0" encoding="UTF-8"?>\n' + inner : inner);
    }
    attachments.push({
      name: el.attrs.dmFileDescr || '',
      mimeType: el.attrs.dmMimeType || '',
      metaType: el.attrs.dmFileMetaType || '',
      guid: el.attrs.dmFileGuid || '',
      upGuid: el.attrs.dmUpFileGuid || '',
      format: el.attrs.dmFormat || '',
      storage,
      size: data ? data.length : 0,
      detectedType: data ? sniff(data) : '',
      data,
    });
  }
  // large messages (velkoobjemová datová zpráva): files stored outside the message
  for (const el of findAll(dm, 'dmExtFile')) {
    attachments.push({
      name: el.attrs.dmFileDescr || el.attrs.dmAttID || '',
      mimeType: el.attrs.dmMimeType || '',
      metaType: el.attrs.dmFileMetaType || '',
      guid: el.attrs.dmFileGuid || '',
      attId: el.attrs.dmAttID || '',
      storage: 'external',
      size: 0,
      detectedType: '',
      data: null,
    });
  }

  const statusCode = f.dmMessageStatus ? parseInt(f.dmMessageStatus, 10) : NaN;
  const hasLegal = ['dmLegalTitleLaw', 'dmLegalTitleYear', 'dmLegalTitleSect', 'dmLegalTitlePar', 'dmLegalTitlePoint'].some((k) => f[k]);
  return {
    type: isDelivery ? 'delivery-info' : 'message',
    rootElement: root.local,
    id: f.dmID || '',
    subject: f.dmAnnotation || '',
    sender: {
      boxId: f.dbIDSender || '', name: f.dmSender || '', address: f.dmSenderAddress || '', type: f.dmSenderType || '',
      orgUnit: f.dmSenderOrgUnit || '', orgUnitNum: f.dmSenderOrgUnitNum || '',
      refNumber: f.dmSenderRefNumber || '', fileMark: f.dmSenderIdent || '',
    },
    recipient: {
      boxId: f.dbIDRecipient || '', name: f.dmRecipient || '', address: f.dmRecipientAddress || '',
      orgUnit: f.dmRecipientOrgUnit || '', orgUnitNum: f.dmRecipientOrgUnitNum || '', toHands: f.dmToHands || '',
      refNumber: f.dmRecipientRefNumber || '', fileMark: f.dmRecipientIdent || '',
    },
    deliveryTime: f.dmDeliveryTime || '',
    acceptanceTime: f.dmAcceptanceTime || '',
    status: Number.isFinite(statusCode) ? Object.assign({ code: statusCode }, MESSAGE_STATUS[statusCode] || { en: '', cs: '' }) : null,
    messageType: f.dmType || '',
    legalTitle: hasLegal ? { law: f.dmLegalTitleLaw || '', year: f.dmLegalTitleYear || '', section: f.dmLegalTitleSect || '', paragraph: f.dmLegalTitlePar || '', point: f.dmLegalTitlePoint || '' } : null,
    personalDelivery: bool(f.dmPersonalDelivery),
    allowSubstituteDelivery: bool(f.dmAllowSubstDelivery),
    fields: f,
    attachments,
    events: findAll(envelope, 'dmEvent').map((ev) => ({ time: textOf(child(ev, 'dmEventTime')), description: textOf(child(ev, 'dmEventDescr')) })),
    hash: hashEl ? { algorithm: hashEl.attrs.algorithm || '', value: textOf(hashEl) } : null,
    qualifiedTimestamp,
  };
}

// ------------------------------------------------------------------ public API
/** Detects the container type: 'cms', 'xml', 'base64', 'pem', 'zip' or 'unknown'. */
export function detect(input) {
  const b = toBytes(input);
  if (b.length < 4) return 'unknown';
  if (b[0] === 0x30 && (b[1] & 0x80 || b[1] > 0x10)) return 'cms';
  let i = 0;
  if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) i = 3;
  while (i < b.length && (b[i] === 0x20 || b[i] === 0x0a || b[i] === 0x0d || b[i] === 0x09)) i++;
  if (b[i] === 0x3c) return 'xml';
  if (b[0] === 0x50 && b[1] === 0x4b) return 'zip';
  const head = String.fromCharCode.apply(null, b.subarray(i, i + 6));
  if (/^MI[A-Za-z0-9+/]{4}/.test(head)) return 'base64';
  if (/^-----BEGIN/.test(head)) return 'pem';
  return 'unknown';
}

/**
 * Parses a .zfo file synchronously (no signature checks).
 * @param {Uint8Array|ArrayBuffer} input file bytes (a Node Buffer works too)
 * @returns {ZfoMessage}
 */
export function parseZfo(input) {
  let b = toBytes(input);
  let type = detect(b);
  if (type === 'base64' || type === 'pem') {
    b = base64ToBytes(utf8(b).replace(/-----[^-]+-----/g, ''));
    type = detect(b);
  }
  if (type === 'zip') throw new ZfoError('form602', 'This .zfo file is a Software602 Form Filler form, not a data message.');
  if (type === 'xml') {
    const isds = parseIsdsXml(utf8(b));
    return Object.assign({ signed: false, signatures: [], certificates: [] }, isds);
  }
  if (type !== 'cms') throw new ZfoError('unknown-format', 'The file does not look like a ZFO data message.');
  const cms = parseCms(b);
  if (!cms.eContent) throw new ZfoError('no-content', 'The signed file contains no message.');
  const isds = parseIsdsXml(utf8(cms.eContent));
  const result = Object.assign({
    signed: true,
    signatures: cms.signers.map((s) => ({
      certificate: s.certificate,
      digestAlgorithm: s.digestAlgorithm,
      signatureAlgorithm: s.signatureAlgorithm,
      signingTime: s.signingTime,
      timestamp: s.timestamp,
    })),
    certificates: cms.certificates,
  }, isds);
  Object.defineProperty(result, '_cms', { value: cms });
  return result;
}

/**
 * Cryptographic integrity check of a parsed message: for every signature, does the content digest
 * match and does the signature match the certificate embedded in the file? Also checks the
 * signature of the qualified time-stamp token (dmQTimestamp), if present.
 *
 * It does NOT check that the certificates are trusted, valid at signing time or not revoked,
 * so a positive result does not prove that the message was issued by ISDS.
 * @param {ZfoMessage} message result of parseZfo
 * @returns {Promise<{signatures: IntegrityResult[], qualifiedTimestamp: IntegrityResult|null}>}
 */
export async function checkIntegrity(message) {
  const cms = message && message._cms;
  const signatures = [];
  if (cms) for (const s of cms.signers) signatures.push(await verifySigner(cms, s));
  const ts = message && message.qualifiedTimestamp;
  const qualifiedTimestamp = ts && ts.cms && ts.cms.signers[0] ? await verifySigner(ts.cms, ts.cms.signers[0]) : null;
  return { signatures, qualifiedTimestamp };
}

/**
 * Parses a .zfo file and (by default) runs the integrity check.
 * @param {Uint8Array|ArrayBuffer} input
 * @param {{integrity?: boolean}} [options] integrity: false skips the check
 * @returns {Promise<ZfoMessage & {integrity?: object}>}
 */
export async function readZfo(input, options = {}) {
  const msg = parseZfo(input);
  if (options.integrity !== false) msg.integrity = await checkIntegrity(msg);
  return msg;
}

/**
 * @typedef {object} ZfoMessage
 * @property {'message'|'delivery-info'} type data message or delivery note (doručenka)
 * @property {boolean} signed whether the file is a CMS-signed envelope
 * @property {string} id dmID
 * @property {string} subject dmAnnotation
 * @property {{boxId: string, name: string, address: string, type: string, orgUnit: string, orgUnitNum: string, refNumber: string, fileMark: string}} sender
 * @property {{boxId: string, name: string, address: string, orgUnit: string, orgUnitNum: string, toHands: string, refNumber: string, fileMark: string}} recipient
 * @property {string} deliveryTime dmDeliveryTime as written in the file (ISO 8601)
 * @property {string} acceptanceTime dmAcceptanceTime as written in the file (ISO 8601)
 * @property {{code: number, en: string, cs: string}|null} status dmMessageStatus
 * @property {string} messageType dmType
 * @property {object|null} legalTitle dmLegalTitle* fields
 * @property {boolean|null} personalDelivery
 * @property {boolean|null} allowSubstituteDelivery
 * @property {Object<string, string>} fields all dm* fields found, with their original ISDS names
 * @property {Array<{name: string, mimeType: string, metaType: string, guid: string, upGuid?: string, format?: string, attId?: string, storage: 'base64'|'xml'|'external'|'missing', size: number, detectedType: string, data: Uint8Array|null}>} attachments
 * @property {Array<{time: string, description: string}>} events delivery events (delivery notes)
 * @property {{algorithm: string, value: string}|null} hash dmHash
 * @property {object|null} qualifiedTimestamp parsed dmQTimestamp: time, serialNumber, hashAlgorithm, hash, authority, certificate
 * @property {Array<object>} signatures certificate, digestAlgorithm, signatureAlgorithm, signingTime, timestamp
 * @property {Array<object>} certificates all certificates embedded in the CMS envelope
 *
 * @typedef {object} IntegrityResult
 * @property {boolean|null} digestOk content digest equals the signed digest (null = not applicable)
 * @property {boolean|null} signatureOk signature matches the embedded certificate's public key (null = could not check)
 * @property {string} reason why a check could not run ('' if it ran)
 */
