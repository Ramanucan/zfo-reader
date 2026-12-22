#!/usr/bin/env node
// Usage: zfo-reader <file.zfo> [--json] [--extract <dir>]
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, basename } from 'node:path';
import { readZfo } from '../index.js';

const args = process.argv.slice(2);
const file = args.find((a, i) => !a.startsWith('--') && args[i - 1] !== '--extract');
const outDir = args.includes('--extract') ? args[args.indexOf('--extract') + 1] : null;
if (!file) {
  console.error('Usage: zfo-reader <file.zfo> [--json] [--extract <dir>]');
  process.exit(1);
}

const show = (label, value) => { if (value) console.log(label.padEnd(16) + value); };
const fmt = (r) => r.signatureOk === null ? 'not checked (' + r.reason + ')' : (r.signatureOk && r.digestOk !== false ? 'intact' : 'NOT intact');

try {
  const m = await readZfo(readFileSync(file));
  if (args.includes('--json')) {
    const out = { ...m, attachments: m.attachments.map(({ data, ...a }) => a) };
    console.log(JSON.stringify(out, (k, v) => (v instanceof Uint8Array ? `<${v.length} bytes>` : v), 2));
  } else {
    show('Type', m.type === 'message' ? 'data message' : 'delivery note');
    show('Message ID', m.id);
    show('Subject', m.subject);
    show('From', [m.sender.name, m.sender.boxId && '(' + m.sender.boxId + ')'].filter(Boolean).join(' '));
    show('To', [m.recipient.name, m.recipient.boxId && '(' + m.recipient.boxId + ')'].filter(Boolean).join(' '));
    show('Delivered', m.deliveryTime);
    show('Accepted', m.acceptanceTime);
    show('Status', m.status && m.status.en);
    for (const s of m.signatures) show('Signed by', s.certificate ? s.certificate.commonName : '(certificate not found)');
    m.integrity.signatures.forEach((r) => show('Integrity', fmt(r) + ' (certificate trust NOT checked)'));
    for (const e of m.events) show('Event', e.time + '  ' + e.description);
    for (const a of m.attachments) show('Attachment', `${a.name} [${a.mimeType || a.detectedType || '?'}, ${a.size} B${a.storage === 'external' ? ', stored outside the message' : ''}]`);
  }
  if (outDir) {
    mkdirSync(outDir, { recursive: true });
    m.attachments.forEach((a, i) => {
      if (!a.data) return;
      const name = basename(a.name || 'attachment-' + (i + 1)).replace(/[<>:"/\\|?*\u0000-\u001f]/g, '_') || 'attachment-' + (i + 1);
      writeFileSync(join(outDir, name), a.data);
      console.error('saved ' + join(outDir, name));
    });
  }
} catch (e) {
  console.error('error: ' + e.message);
  process.exit(2);
}
