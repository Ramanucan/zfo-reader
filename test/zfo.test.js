import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readZfo, parseZfo, checkIntegrity, detect, sniff, ZfoError, MESSAGE_STATUS } from '../index.js';

const read = (n) => new Uint8Array(readFileSync(new URL('./fixtures/' + n, import.meta.url)));
const text = (bytes) => new TextDecoder().decode(bytes);
const OK = { digestOk: true, signatureOk: true, reason: '' };

test('signed message (RSA): sender, recipient, dates, status, attachments, integrity', async () => {
  const m = await readZfo(read('message-rsa.zfo'));
  assert.equal(m.type, 'message');
  assert.equal(m.signed, true);
  assert.equal(m.id, '9999001');
  assert.equal(m.subject, 'Rozhodnutí ve věci č. 123/2026 & poučení');
  assert.deepEqual(m.sender, {
    boxId: 'abc1234', name: 'Ukázkový úřad (smyšlený)', address: 'Vzorová 1, 100 00 Praha 1', type: '10',
    orgUnit: '', orgUnitNum: '', refNumber: 'UK-123/2026', fileMark: 'SPIS-42',
  });
  assert.equal(m.recipient.boxId, 'xyz9876');
  assert.equal(m.recipient.name, 'Jan Vzorový (smyšlená osoba)');
  assert.equal(m.deliveryTime, '2026-03-02T09:15:00.000+01:00');
  assert.equal(m.acceptanceTime, '2026-03-03T18:40:12.000+01:00');
  assert.deepEqual(m.status, { code: 6, ...MESSAGE_STATUS[6] });
  assert.equal(m.messageType, 'V');
  assert.deepEqual(m.legalTitle, { law: '500', year: '2004', section: '19', paragraph: '', point: '' });
  assert.equal(m.personalDelivery, false);
  assert.equal(m.allowSubstituteDelivery, true);
  assert.equal(m.fields.dmAttachmentSize, '3');
  assert.deepEqual(m.hash, { algorithm: 'SHA-256', value: 'bm90IGEgcmVhbCBoYXNoIC0gdWthemth' });

  assert.equal(m.attachments.length, 3);
  const [pdf, txt, xml] = m.attachments;
  assert.equal(pdf.name, 'rozhodnuti-ukazka.pdf');
  assert.equal(pdf.metaType, 'main');
  assert.equal(pdf.storage, 'base64');
  assert.equal(pdf.detectedType, 'application/pdf');
  assert.equal(pdf.size, pdf.data.length);
  assert.match(Buffer.from(pdf.data).toString('latin1'), /%%EOF\s*$/);
  assert.equal(text(txt.data), 'Ukázková textová příloha.\nŽluťoučký kůň úpěl ďábelské ódy.\n');
  assert.equal(xml.storage, 'xml');
  assert.match(text(xml.data), /<data xmlns="urn:ukazka"><polozka>1<\/polozka><\/data>/);

  assert.equal(m.signatures.length, 1);
  const s = m.signatures[0];
  assert.equal(s.certificate.commonName, 'Ukazkova pecet ISDS (smyslena)');
  assert.equal(s.certificate.organization, 'Ukazkova certifikacni autorita (smyslena)');
  assert.ok(s.certificate.notAfter > s.certificate.notBefore);
  assert.equal(s.digestAlgorithm, 'SHA-256');
  assert.ok(s.signingTime instanceof Date);
  assert.deepEqual(m.integrity, { signatures: [OK], qualifiedTimestamp: null });
});

test('EC signature, BER (indefinite length) and base64-wrapped files give the same message', async () => {
  for (const f of ['message-ec.zfo', 'message-ber.zfo', 'message-base64.zfo']) {
    const m = await readZfo(read(f));
    assert.equal(m.id, '9999001', f);
    assert.equal(m.attachments.length, 3, f);
    assert.deepEqual(m.integrity.signatures, [OK], f);
  }
  assert.equal(detect(read('message-base64.zfo')), 'base64');
  assert.equal(detect(read('message-ber.zfo')), 'cms');
});

test('signature without signed attributes: no digest to compare, signature still checked', async () => {
  const m = await readZfo(read('message-noattr.zfo'));
  assert.deepEqual(m.integrity.signatures, [{ digestOk: null, signatureOk: true, reason: '' }]);
  assert.equal(m.signatures[0].signingTime, null);
});

test('changed content is detected (digest mismatch)', async () => {
  const m = await readZfo(read('message-tampered.zfo'));
  assert.equal(m.sender.refNumber, 'UK-923/2026');
  assert.equal(m.integrity.signatures[0].digestOk, false);
});

test('unsigned XML message', async () => {
  const m = await readZfo(read('message-unsigned.zfo'));
  assert.equal(m.signed, false);
  assert.equal(m.id, '9999001');
  assert.deepEqual(m.signatures, []);
  assert.deepEqual(m.integrity, { signatures: [], qualifiedTimestamp: null });
});

test('delivery note (doručenka): events and status', async () => {
  const m = parseZfo(read('delivery-rsa.zfo'));
  assert.equal(m.type, 'delivery-info');
  assert.equal(m.status.code, 7);
  assert.equal(m.events.length, 3);
  assert.deepEqual(m.events[2], { time: '2026-03-03T18:40:12.000+01:00', description: 'EV4: Zpráva byla doručena přihlášením.' });
  assert.deepEqual(m.attachments, []);
  assert.equal(m.integrity, undefined, 'parseZfo does not run checks');
  const res = await checkIntegrity(m);
  assert.deepEqual(res.signatures, [OK]);
});

test('integrity check can be skipped', async () => {
  const m = await readZfo(read('message-rsa.zfo'), { integrity: false });
  assert.equal(m.integrity, undefined);
});

test('JSON output stays small (internal key material is not enumerable)', () => {
  const json = JSON.stringify(parseZfo(read('message-rsa.zfo')));
  assert.ok(!json.includes('"spki"'));
  assert.ok(!json.includes('"_cms"'));
});

test('clear errors for other files', () => {
  const code = (bytes) => { try { parseZfo(bytes); } catch (e) { assert.ok(e instanceof ZfoError, e); return e.code; } return 'no error'; };
  const enc = (s) => new TextEncoder().encode(s);
  assert.equal(code(enc('PK\u0003\u0004 Form Filler form')), 'form602');
  assert.equal(code(enc('just some text')), 'unknown-format');
  assert.equal(code(enc('<?xml version="1.0"?><other/>')), 'not-isds');
  assert.equal(code(enc('<a><b></a>')), 'xml');
  const cut = read('message-rsa.zfo').subarray(0, 2000);
  assert.equal(code(cut), 'asn1');
});

test('sniff recognises common attachment types', () => {
  const enc = (s) => new TextEncoder().encode(s);
  assert.equal(sniff(enc('%PDF-1.7')), 'application/pdf');
  assert.equal(sniff(new Uint8Array([0xff, 0xd8, 0xff, 0xe0])), 'image/jpeg');
  assert.equal(sniff(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a])), 'image/png');
  assert.equal(sniff(enc('<?xml version="1.0"?>')), 'text/xml');
  assert.equal(sniff(enc('hello')), '');
});
