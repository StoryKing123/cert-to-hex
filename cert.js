const fs = require('node:fs');
const path = require('node:path');
const { createHash, X509Certificate } = require('node:crypto');

const CERT_SUBJECT = process.env.CERT_SUBJECT ?? null;
const DEFAULT_CERT_PATH = path.join(__dirname, 'test3_ce9ff126d5fc4f6fb082df386d2f899c.cer');

function loadCertificate(certPath) {
  const fileData = fs.readFileSync(certPath);
  const textData = fileData.toString('utf8').trim();

  if (textData.startsWith('-----BEGIN CERTIFICATE-----')) {
    return new X509Certificate(textData);
  }

  if (/^[A-Za-z0-9+/=\r\n]+$/.test(textData)) {
    return new X509Certificate(Buffer.from(textData.replace(/\s+/g, ''), 'base64'));
  }

  return new X509Certificate(fileData);
}

function readCertificate(certPath = DEFAULT_CERT_PATH) {
  const certificate = loadCertificate(certPath);

  if (CERT_SUBJECT && certificate.subject !== CERT_SUBJECT) {
    throw new Error(
      `Unexpected certificate subject: ${certificate.subject}. Expected: ${CERT_SUBJECT}`,
    );
  }

  return certificate.raw;
}

function getCertificateSha256Hex(options = {}) {
  const { certPath = DEFAULT_CERT_PATH, uppercase = false } = options;
  const rawData = readCertificate(certPath);
  const hash = createHash('sha256').update(rawData).digest('hex');
  return uppercase ? hash.toUpperCase() : hash;
}

const uppercase = process.argv.includes('--upper');
console.log(getCertificateSha256Hex({ uppercase }));
