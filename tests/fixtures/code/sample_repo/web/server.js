// Synthetic fixture for the JavaScript detector.
const crypto = require('crypto');
const tls = require('tls');
const jwt = require('jsonwebtoken');

const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ecdh = crypto.createECDH('prime256v1');
const dhg = crypto.createDiffieHellman(2048);
const signer = crypto.createSign('SHA256');
const digest = crypto.createHash('md5').update('x').digest('hex');
const ok = crypto.createHash('sha256');
const legacy = crypto.createCipheriv('des-ede3-cbc', key, iv);

const server = tls.createServer({ minVersion: 'TLSv1', key, cert });
const old = tls.createSecureContext({ secureProtocol: 'TLSv1_method' });
const modern = tls.createServer({ minVersion: 'TLSv1.2' });

const token = jwt.sign(payload, privateKey, { algorithm: 'RS256' });
const claims = jwt.verify(token, key, { algorithms: ['HS256', 'none'] });
// crypto.createHash('md5') in a comment is not reported
const db = "postgres://app:hunter2@db.internal:5432/app?sslmode=disable";
