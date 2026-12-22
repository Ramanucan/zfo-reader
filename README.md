# zfo-reader

No coding needed? Open your file in the browser: https://zfo-ctecka.albatroshami.workers.dev (free, files stay on your device)

Read Czech data box messages (`.zfo`, *datová zpráva*) and delivery notes (*doručenka*) in JavaScript. You get the sender, recipient, subject, dates, delivery status, delivery events and every attachment as bytes.

- No dependencies
- Works in the browser and in Node.js 18+ (ES module)
- Runs entirely in memory; nothing is sent anywhere

A `.zfo` file from the Czech ISDS system is a CMS/PKCS#7 signed envelope (DER or BER, sometimes base64) around an XML document. Attachments are stored inside that XML as base64 or as inline XML. This library unpacks all of that.

## Install

The package is not published to npm. Copy the folder into your project, or install it from a local path:

```sh
npm install ./zfo-reader
```

## Usage

```js
import { readFile } from 'node:fs/promises';
import { readZfo } from 'zfo-reader';

const msg = await readZfo(await readFile('zprava.zfo'));

msg.type;            // 'message' or 'delivery-info' (doručenka)
msg.id;              // dmID
msg.subject;         // dmAnnotation
msg.sender;          // { boxId, name, address, type, orgUnit, orgUnitNum, refNumber, fileMark }
msg.recipient;       // { boxId, name, address, orgUnit, orgUnitNum, toHands, refNumber, fileMark }
msg.deliveryTime;    // '2026-03-02T09:15:00.000+01:00' (as written in the file)
msg.acceptanceTime;
msg.status;          // { code: 6, en: 'Delivered (recipient logged in)', cs: 'Doručena přihlášením' }
msg.events;          // delivery notes: [{ time, description }]
msg.fields;          // every dm* field with its original ISDS name

for (const a of msg.attachments) {
  a.name;            // dmFileDescr, e.g. 'rozhodnuti.pdf'
  a.mimeType;        // as declared in the message
  a.detectedType;    // from the first bytes: 'application/pdf', 'image/png', …
  a.metaType;        // 'main' | 'enclosure' | 'signature' | 'meta'
  a.data;            // Uint8Array (null for files stored outside the message)
}

msg.signatures;      // [{ certificate: { commonName, organization, issuerCommonName, notBefore, notAfter, … }, signingTime, timestamp }]
msg.qualifiedTimestamp; // dmQTimestamp: { time, authority, serialNumber, hashAlgorithm, hash }
msg.integrity;       // see below
```

In the browser:

```js
import { readZfo } from './zfo-reader/index.js';

const msg = await readZfo(await file.arrayBuffer());
const pdf = msg.attachments.find((a) => a.detectedType === 'application/pdf');
if (pdf) window.open(URL.createObjectURL(new Blob([pdf.data], { type: 'application/pdf' })));
```

Synchronous parsing without any checks: `parseZfo(bytes)`.

### Command line

```sh
node bin/cli.js examples/sample.zfo                  # summary
node bin/cli.js examples/sample.zfo --json           # everything (attachment bytes left out)
node bin/cli.js examples/sample.zfo --extract out/   # save the attachments
```

## Integrity check: what it does and does not mean

`readZfo` (and `checkIntegrity(parseZfo(bytes))`) runs two checks with WebCrypto for every signature in the file:

1. `digestOk`: the message content still matches the digest that was signed (`false` = the content was changed after signing; `null` = the file has no signed digest to compare).
2. `signatureOk`: the signature matches the public key of the certificate **embedded in the same file**.

The signature on the qualified time stamp (`dmQTimestamp`) is checked the same way.

**It does not check certificate trust.** There is no certificate chain validation, no check against the Czech trusted list, no revocation (CRL/OCSP) check and no check that the certificate was valid at signing time. A file signed with any self-made certificate passes both checks. So `intact` means "not modified since it was signed by the key in this file", not "genuinely issued by ISDS" and not a qualified validation in the sense of eIDAS. For a legally relevant check use an official validation service.

Pass `{ integrity: false }` to skip the checks.

## API

| Function | Returns |
|---|---|
| `readZfo(bytes, { integrity = true })` | `Promise<message>` with `integrity` |
| `parseZfo(bytes)` | message, synchronous, no checks |
| `checkIntegrity(message)` | `Promise<{ signatures: [{ digestOk, signatureOk, reason }], qualifiedTimestamp }>` |
| `detect(bytes)` | `'cms'`, `'xml'`, `'base64'`, `'pem'`, `'zip'` or `'unknown'` |
| `sniff(bytes)` | MIME type guessed from the first bytes, or `''` |
| `base64ToBytes(string)` | `Uint8Array` |
| `MESSAGE_STATUS`, `FILE_META` | code lists with English and Czech labels |

`bytes` can be a `Uint8Array`, `ArrayBuffer` or Node `Buffer`. Errors are thrown as `ZfoError` with a `code`: `form602`, `unknown-format`, `not-cms`, `no-content`, `not-isds`, `xml`, `asn1`.

## Limits

- Software602 Form Filler files also use the `.zfo` extension; they are a different format and are rejected with code `form602`.
- Large messages (*velkoobjemové datové zprávy*) can reference files stored outside the message (`dmExtFile`). These are listed with `storage: 'external'` and `data: null`; the library cannot download them.
- No PDF rendering or conversion; you get the attachment bytes.
- Certificate trust is not checked (see above).
- Not affiliated with the Czech Ministry of the Interior or the ISDS operator.
- Tested with invented files made with OpenSSL (`test/fixtures`, generator `scripts/make-fixtures.js`) and, during development, with public ISDS test files from CZ.NIC; those are not included here.

## Tests

```sh
npm test
```

All names in the test files are invented and marked *smyšlený*.

## Čeština

Nepotřebujete programovat? Otevřete soubor v prohlížeči: https://zfo-ctecka.albatroshami.workers.dev (zdarma, soubory zůstávají ve vašem zařízení)

`zfo-reader` je knihovna v JavaScriptu, která čte datové zprávy (`.zfo`) a doručenky: odesílatele a adresáta (včetně ID datových schránek), věc, data dodání a doručení, stav zprávy, události doručenky a všechny přílohy. Nemá žádné závislosti, funguje v prohlížeči i v Node.js 18+ a soubor nikam neodesílá.

```js
import { readZfo } from 'zfo-reader';
const zprava = await readZfo(bajty);
console.log(zprava.sender.name, zprava.subject, zprava.attachments.map((a) => a.name));
```

Kontrola integrity ověří pouze to, že obsah nebyl po podpisu změněn a že podpis odpovídá certifikátu uloženému v souboru. **Neověřuje důvěryhodnost certifikátu** (řetězec, důvěryhodný seznam, odvolání), takže nenahrazuje oficiální ověření. Formuláře Software602 (Form Filler) nejsou podporovány.

## License

MIT © 2026 emirdesing
