import { describe, it, expect } from 'vitest';
import { encrypt, decrypt } from '../../src/infrastructure/crypto/encryption';

describe('AES-256-GCM Encryption Infrastructure', () => {
  const secretKey = 'f4b238d9980e46a782b1c4e9760d84a1e9481bc26048d39c57d90a6f8742b891';
  const plainText = 'my-super-secret-oauth-client-secret-value-12345';

  it('should encrypt plaintext into IV:TAG:CIPHERTEXT format and decrypt it back accurately', () => {
    const encrypted = encrypt(plainText, secretKey);

    expect(encrypted).not.toBe(plainText);
    const parts = encrypted.split(':');
    expect(parts.length).toBe(3); // IV, Auth Tag, Ciphertext

    const decrypted = decrypt(encrypted, secretKey);
    expect(decrypted).toBe(plainText);
  });

  it('should generate different ciphertexts (random IVs) for the same plaintext', () => {
    const encrypted1 = encrypt(plainText, secretKey);
    const encrypted2 = encrypt(plainText, secretKey);

    expect(encrypted1).not.toBe(encrypted2);
    expect(decrypt(encrypted1, secretKey)).toBe(plainText);
    expect(decrypt(encrypted2, secretKey)).toBe(plainText);
  });

  it('should fail decryption when ciphertext has been tampered with (authenticated encryption check)', () => {
    const encrypted = encrypt(plainText, secretKey);
    const [iv, tag, ciphertext] = encrypted.split(':');

    // Tamper with ciphertext
    const tamperedCiphertext =
      ciphertext.slice(0, -2) + (ciphertext.slice(-2) === 'aa' ? 'bb' : 'aa');
    const tamperedPayload = `${iv}:${tag}:${tamperedCiphertext}`;

    expect(() => decrypt(tamperedPayload, secretKey)).toThrow();
  });

  it('should throw an error on malformed payload format', () => {
    expect(() => decrypt('not-a-valid-payload', secretKey)).toThrowError(
      /Invalid encrypted payload format/,
    );
  });
});
