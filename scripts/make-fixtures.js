// Regenerates the invented test files in test/fixtures (no personal data; every name is marked "smyšlený").
// Usage: node scripts/make-fixtures.js   (needs openssl in PATH; creates new throw-away keys each run)
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'test', 'fixtures');

function minimalPdf(lines) {
  const esc = (s) => s.replace(/[\\()]/g, (c) => '\\' + c);
  let stream = 'BT /F1 14 Tf 60 760 Td 18 TL\n';
  for (const l of lines) stream += '(' + esc(l) + ') Tj T*\n';
  stream += 'ET';
  const objs = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
    '<< /Length ' + Buffer.byteLength(stream, 'latin1') + ' >>\nstream\n' + stream + '\nendstream',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
  ];
  let out = '%PDF-1.4\n';
  const offs = [];
  objs.forEach((o, i) => {
    offs.push(Buffer.byteLength(out, 'latin1'));
    out += (i + 1) + ' 0 obj\n' + o + '\nendobj\n';
  });
  const xref = Buffer.byteLength(out, 'latin1');
  out += 'xref\n0 ' + (objs.length + 1) + '\n0000000000 65535 f \n';
  for (const o of offs) out += String(o).padStart(10, '0') + ' 00000 n \n';
  out += 'trailer\n<< /Size ' + (objs.length + 1) + ' /Root 1 0 R >>\nstartxref\n' + xref + '\n%%EOF\n';
  return Buffer.from(out, 'latin1');
}

const b64 = (buf) => buf.toString('base64').replace(/(.{76})/g, '$1\n');

const pdf = minimalPdf([
  'UKAZKA - smysleny dokument',
  'Rozhodnuti c. 123/2026 (vymysleny priklad)',
  'Tento soubor slouzi jen k vyzkouseni ZFO ctecky.',
  'Neobsahuje zadne skutecne osobni udaje.',
]);
const note = Buffer.from('Ukázková textová příloha.\nŽluťoučký kůň úpěl ďábelské ódy.\n', 'utf8');

function messageXml() {
  return `<?xml version="1.0" encoding="UTF-8"?>
<q:MessageDownloadResponse xmlns:q="http://isds.czechpoint.cz/v20/message" xmlns:p="http://isds.czechpoint.cz/v20">
<q:dmReturnedMessage dmType="V">
<p:dmDm>
<p:dmID>9999001</p:dmID>
<p:dbIDSender>abc1234</p:dbIDSender>
<p:dmSender>Ukázkový úřad (smyšlený)</p:dmSender>
<p:dmSenderAddress>Vzorová 1, 100 00 Praha 1</p:dmSenderAddress>
<p:dmSenderType>10</p:dmSenderType>
<p:dmRecipient>Jan Vzorový (smyšlená osoba)</p:dmRecipient>
<p:dmRecipientAddress>Příkladová 22, 602 00 Brno</p:dmRecipientAddress>
<p:dmAmbiguousRecipient>false</p:dmAmbiguousRecipient>
<p:dmSenderOrgUnit/>
<p:dmSenderOrgUnitNum/>
<p:dbIDRecipient>xyz9876</p:dbIDRecipient>
<p:dmRecipientOrgUnit/>
<p:dmRecipientOrgUnitNum/>
<p:dmToHands/>
<p:dmAnnotation>Rozhodnutí ve věci č. 123/2026 &amp; poučení</p:dmAnnotation>
<p:dmRecipientRefNumber/>
<p:dmSenderRefNumber>UK-123/2026</p:dmSenderRefNumber>
<p:dmRecipientIdent/>
<p:dmSenderIdent>SPIS-42</p:dmSenderIdent>
<p:dmLegalTitleLaw>500</p:dmLegalTitleLaw>
<p:dmLegalTitleYear>2004</p:dmLegalTitleYear>
<p:dmLegalTitleSect>19</p:dmLegalTitleSect>
<p:dmLegalTitlePar/>
<p:dmLegalTitlePoint/>
<p:dmPersonalDelivery>false</p:dmPersonalDelivery>
<p:dmAllowSubstDelivery>true</p:dmAllowSubstDelivery>
<p:dmFiles>
<p:dmFile dmMimeType="application/pdf" dmFileMetaType="main" dmFileDescr="rozhodnuti-ukazka.pdf">
<p:dmEncodedContent>${b64(pdf)}</p:dmEncodedContent>
</p:dmFile>
<p:dmFile dmMimeType="text/plain" dmFileMetaType="enclosure" dmFileDescr="poznamka.txt">
<p:dmEncodedContent>${b64(note)}</p:dmEncodedContent>
</p:dmFile>
<p:dmFile dmMimeType="application/xml" dmFileMetaType="enclosure" dmFileDescr="data.xml">
<p:dmXMLContent><data xmlns="urn:ukazka"><polozka>1</polozka></data></p:dmXMLContent>
</p:dmFile>
</p:dmFiles>
</p:dmDm>
<q:dmHash algorithm="SHA-256">bm90IGEgcmVhbCBoYXNoIC0gdWthemth</q:dmHash>
<q:dmDeliveryTime>2026-03-02T09:15:00.000+01:00</q:dmDeliveryTime>
<q:dmAcceptanceTime>2026-03-03T18:40:12.000+01:00</q:dmAcceptanceTime>
<q:dmMessageStatus>6</q:dmMessageStatus>
<q:dmAttachmentSize>3</q:dmAttachmentSize>
</q:dmReturnedMessage>
</q:MessageDownloadResponse>
`;
}

function deliveryXml() {
  return `<?xml version="1.0" encoding="UTF-8"?>
<q:GetDeliveryInfoResponse xmlns:q="http://isds.czechpoint.cz/v20/message" xmlns:p="http://isds.czechpoint.cz/v20">
<q:dmDelivery>
<p:dmDm>
<p:dmID>9999001</p:dmID>
<p:dbIDSender>abc1234</p:dbIDSender>
<p:dmSender>Ukázkový úřad (smyšlený)</p:dmSender>
<p:dmSenderAddress>Vzorová 1, 100 00 Praha 1</p:dmSenderAddress>
<p:dmSenderType>10</p:dmSenderType>
<p:dmRecipient>Jan Vzorový (smyšlená osoba)</p:dmRecipient>
<p:dmRecipientAddress>Příkladová 22, 602 00 Brno</p:dmRecipientAddress>
<p:dbIDRecipient>xyz9876</p:dbIDRecipient>
<p:dmAnnotation>Rozhodnutí ve věci č. 123/2026 &amp; poučení</p:dmAnnotation>
</p:dmDm>
<q:dmHash algorithm="SHA-256">bm90IGEgcmVhbCBoYXNoIC0gdWthemth</q:dmHash>
<q:dmDeliveryTime>2026-03-02T09:15:00.000+01:00</q:dmDeliveryTime>
<q:dmAcceptanceTime>2026-03-03T18:40:12.000+01:00</q:dmAcceptanceTime>
<q:dmMessageStatus>7</q:dmMessageStatus>
<q:dmEvents>
<q:dmEvent><q:dmEventTime>2026-03-02T09:15:00.000+01:00</q:dmEventTime><q:dmEventDescr>EV0: Zpráva byla podána.</q:dmEventDescr></q:dmEvent>
<q:dmEvent><q:dmEventTime>2026-03-02T09:15:01.000+01:00</q:dmEventTime><q:dmEventDescr>EV5: Zpráva byla dodána do schránky adresáta.</q:dmEventDescr></q:dmEvent>
<q:dmEvent><q:dmEventTime>2026-03-03T18:40:12.000+01:00</q:dmEventTime><q:dmEventDescr>EV4: Zpráva byla doručena přihlášením.</q:dmEventDescr></q:dmEvent>
</q:dmEvents>
</q:dmDelivery>
</q:GetDeliveryInfoResponse>
`;
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zfo-fixtures-'));
const run = (args) => execFileSync('openssl', args, { cwd: tmp, stdio: ['ignore', 'pipe', 'pipe'] });
const subj = (cn) => '/C=CZ/O=Ukazkova certifikacni autorita (smyslena)/CN=' + cn;

run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'rsa.key', '-out', 'rsa.crt', '-days', '3650', '-sha256', '-subj', subj('Ukazkova pecet ISDS (smyslena)')]);
run(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ec.key', '-out', 'ec.crt', '-days', '3650', '-sha256', '-subj', subj('Ukazkova EC pecet (smyslena)')]);

function sign(xml, key, crt, name, extra = []) {
  fs.writeFileSync(path.join(tmp, 'in.xml'), xml, 'utf8');
  run(['cms', '-sign', '-binary', '-nodetach', '-md', 'sha256', '-in', 'in.xml', '-signer', crt, '-inkey', key, '-outform', 'DER', '-out', 'out.der', ...extra]);
  fs.copyFileSync(path.join(tmp, 'out.der'), path.join(OUT, name));
  console.log('written', name);
}

sign(messageXml(), 'rsa.key', 'rsa.crt', 'message-rsa.zfo');
sign(deliveryXml(), 'rsa.key', 'rsa.crt', 'delivery-rsa.zfo');
sign(messageXml(), 'ec.key', 'ec.crt', 'message-ec.zfo');
sign(messageXml(), 'rsa.key', 'rsa.crt', 'message-noattr.zfo', ['-noattr']); // no signed attributes
sign(messageXml(), 'rsa.key', 'rsa.crt', 'message-ber.zfo', ['-stream']); // BER, indefinite lengths
fs.writeFileSync(path.join(OUT, 'message-base64.zfo'), fs.readFileSync(path.join(OUT, 'message-rsa.zfo')).toString('base64'));
fs.writeFileSync(path.join(OUT, 'message-unsigned.zfo'), messageXml(), 'utf8');
// same length, one character changed -> the digest check must fail
const tampered = Buffer.from(fs.readFileSync(path.join(OUT, 'message-rsa.zfo')));
const idx = tampered.indexOf(Buffer.from('UK-123/2026'));
tampered[idx + 3] = '9'.charCodeAt(0);
fs.writeFileSync(path.join(OUT, 'message-tampered.zfo'), tampered);
fs.copyFileSync(path.join(OUT, 'message-rsa.zfo'), path.join(ROOT, 'examples', 'sample.zfo'));

fs.rmSync(tmp, { recursive: true, force: true });
