import * as jose from 'jose';

export async function issue() {
  const { privateKey } = await jose.generateKeyPair('ES256');
  const jwe = await new jose.CompactEncrypt(data).setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM' });
  const unsigned = new jose.UnsecuredJWT({ sub: '1' }).encode();
  const kem = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
  return { privateKey, jwe, unsigned, kem };
}
