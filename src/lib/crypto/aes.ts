/**
 * src/lib/crypto/aes.ts
 *
 * AES-256-GCM implementation using the WebCrypto API.
 * 
 * Security Rationale:
 * - We exclusively use AES-256-GCM as it provides both confidentiality and authenticity.
 * - Nonces (Initialization Vectors - IV) must be exactly 12 bytes for GCM.
 * - Nonces must NEVER be reused for the same key. The Double Ratchet will ensure key rotation, 
 *   but we strictly enforce cryptographically random 12-byte IVs for each encryption operation.
 * - Associated Data (AD) is used to authenticate headers without encrypting them, 
 *   thwarting tampering attacks on the message metadata.
 */

export interface EncryptedPayload {
  ciphertext: ArrayBuffer;
  iv: Uint8Array;
}

/**
 * Encrypts data using AES-GCM.
 * 
 * @param key - A CryptoKey object representing an AES-GCM key (must be 256 bits for this application).
 * @param plaintext - The raw byte array to encrypt.
 * @param associatedData - Optional unencrypted authenticated data (e.g., message headers) to include in the GCM MAC.
 * @returns The ciphertext buffer (which includes the auth tag) and the 12-byte IV used.
 */
export async function encryptSymmetric(
  key: CryptoKey,
  plaintext: ArrayBuffer,
  associatedData?: ArrayBuffer
): Promise<EncryptedPayload> {
  // Generate a strictly random 12-byte (96-bit) IV as recommended by NIST SP 800-38D for AES-GCM
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const algorithm: AesGcmParams = {
    name: 'AES-GCM',
    iv,
    ...(associatedData && { additionalData: associatedData }) // Optional Associated Data
  };

  // The resulting ciphertext buffer automatically includes the 16-byte authentication tag at the end.
  const ciphertext = await crypto.subtle.encrypt(
    algorithm,
    key,
    plaintext
  );

  return { ciphertext, iv };
}

/**
 * Decrypts an AES-GCM encrypted payload.
 * 
 * @param key - The AES-GCM CryptoKey.
 * @param ciphertext - The encrypted bytes (including the auth tag).
 * @param iv - The 12-byte nonce used during encryption.
 * @param associatedData - The exact associated data (AD) provided during encryption, if any.
 * @returns The decrypted plaintext byte array.
 * @throws Will throw if the authentication tag is invalid or if decryption fails (e.g. wrong key/AD/IV).
 */
export async function decryptSymmetric(
  key: CryptoKey,
  ciphertext: ArrayBuffer,
  iv: Uint8Array,
  associatedData?: ArrayBuffer
): Promise<ArrayBuffer> {
  const algorithm: AesGcmParams = {
    name: 'AES-GCM',
    iv: iv as any,
    ...(associatedData && { additionalData: associatedData })
  };

  // Integrity is verified here. If the ciphertext, iv, or associatedDta have been tampered with,
  // this will securely throw an OperationError, preventing unverified data processing.
  const plaintext = await crypto.subtle.decrypt(
    algorithm,
    key,
    ciphertext
  );

  return plaintext;
}

/**
 * Utility: Import a raw byte array as an AES-GCM CryptoKey.
 * 
 * @param rawKey - The 32-byte (256-bit) key material derived from HKDF.
 */
export async function importAesKey(rawKey: ArrayBuffer): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    'raw',
    rawKey,
    { name: 'AES-GCM' },
    false, // key material is strictly non-extractable outside the secure context
    ['encrypt', 'decrypt']
  );
}
