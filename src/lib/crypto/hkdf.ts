/**
 * src/lib/crypto/hkdf.ts
 *
 * HMAC-based Extract-and-Expand Key Derivation Function (RFC 5869).
 * 
 * Security Rationale:
 * - HKDF securely derivers cryptographically strong key material from a shared secret.
 * - Used heavily during X3DH to mix ECDH outputs into a Master Secret, and in 
 *   the Double Ratchet to safely advance the Root and Message Chains without leaking keys.
 */

export async function deriveHKDF(
  ikm: ArrayBuffer,
  salt: ArrayBuffer,
  info: ArrayBuffer,
  lengthBits: number = 256,
  hash: string = 'SHA-256'
): Promise<ArrayBuffer> {
  try {
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      ikm,
      { name: 'HKDF' },
      false, // non-extractable Key
      ['deriveBits']
    );

    return await crypto.subtle.deriveBits(
      {
        name: 'HKDF',
        hash,
        salt,
        info,
      },
      keyMaterial,
      lengthBits
    );
  } catch (error) {
    console.error('[HKDF] Core derivation failed. Preserving error boundaries.');
    throw new Error('HKDF_DERIVATION_FAILED');
  }
}

/**
 * Convenience wrapper for HMAC to advance a symmetric ratchet chain.
 * Uses a single fixed key to derive the next state and the message key.
 */
export async function deriveHMAC(keyBytes: ArrayBuffer, data: Uint8Array): Promise<ArrayBuffer> {
  try {
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    return await crypto.subtle.sign('HMAC', cryptoKey, data as any);
  } catch (e) {
    console.error('[HMAC] Derivation failed.');
    throw new Error('HMAC_DERIVATION_FAILED');
  }
}
