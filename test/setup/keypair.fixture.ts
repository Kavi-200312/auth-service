import { generateKeyPairSync } from 'crypto';

export interface RsaKeyPairFixture {
  readonly privateKeyPem: string;
  readonly publicKeyPem: string;
}

export function generateRsaKeyPair(): RsaKeyPairFixture {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: {
      type: 'spki',
      format: 'pem',
    },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem',
    },
  });

  return {
    privateKeyPem: privateKey,
    publicKeyPem: publicKey,
  };
}
