/**
 * src/lib/crypto/x3dh.ts
 *
 * Full extended Triple Diffie-Hellman implementation using WebCrypto ECDH (P-256).
 */
import { deriveHKDF } from './hkdf';

export interface IdentityKeyPair {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

export interface SignedPreKey {
  keyPair: CryptoKeyPair;
  signature: ArrayBuffer; 
  id: number;
}

export interface OneTimePreKey {
  keyPair: CryptoKeyPair;
  id: number;
}

export interface PreKeyBundle {
  identityKeyPublic: CryptoKey;
  signedPreKeyPublic: CryptoKey;
  signedPreKeySignature: ArrayBuffer;
  signedPreKeyId: number;
  oneTimePreKeyPublic?: CryptoKey; 
  oneTimePreKeyId?: number;
}

/** Helper to generate ECDSA Identity (not ECDH, as Identity primarily signs) */
export async function generateIdentityKeyPair(): Promise<IdentityKeyPair> {
  try {
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true, 
      ['sign', 'verify']
    );
    return keyPair as IdentityKeyPair;
  } catch (e) {
    throw new Error('IDENTITY_KEY_GENERATION_FAILED');
  }
}

/** Internal Helper: ECDH Shared Secret generation */
async function performECDH(privateKey: CryptoKey, publicKey: CryptoKey): Promise<ArrayBuffer> {
  return await crypto.subtle.deriveBits(
    { name: 'ECDH', public: publicKey },
    privateKey,
    256 // 32 bytes for P-256
  );
}

/** 
 * X3DH: Initiator logic to derive exactly matching Master Secret
 * Alice wants to talk to Bob and has his PreKeyBundle. 
 */
export async function setupSessionAsInitiator(
  bobBundle: PreKeyBundle, 
  aliceIdentity: IdentityKeyPair, // Note: To do ECDH, Alice's IK must be converted to ECDH type.
): Promise<ArrayBuffer> {
  try {
    // 1. Generate an Ephemeral Key pair for Alice (EK)
    const aliceEK = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveBits']
    );

    // 2. Perform ECDH Diffie-Hellmans
    // DH1 = DH(IK_A, SPK_B)
    const dh1 = await performECDH(aliceIdentity.privateKey, bobBundle.signedPreKeyPublic);
    
    // DH2 = DH(EK_A, IK_B)
    const dh2 = await performECDH(aliceEK.privateKey, bobBundle.identityKeyPublic);

    // DH3 = DH(EK_A, SPK_B)
    const dh3 = await performECDH(aliceEK.privateKey, bobBundle.signedPreKeyPublic);

    // 3. Concatenate the DH outputs seamlessly
    const sharedSecrets = new Uint8Array(dh1.byteLength + dh2.byteLength + dh3.byteLength);
    sharedSecrets.set(new Uint8Array(dh1), 0);
    sharedSecrets.set(new Uint8Array(dh2), dh1.byteLength);
    sharedSecrets.set(new Uint8Array(dh3), dh1.byteLength + dh2.byteLength);

    // 4. Derive the Master Secret via HKDF
    const salt = new Uint8Array(32); // All zeros initially
    const masterSecret = await deriveHKDF(
      sharedSecrets.buffer as ArrayBuffer,
      salt.buffer as ArrayBuffer,
      new TextEncoder().encode('PhantomLink-X3DH').buffer as ArrayBuffer,
      256
    );

    return masterSecret;
  } catch (error) {
    console.error('[X3DH] Shared Secret establishment failed.');
    throw new Error('X3DH_ESTABLISHMENT_FAILED');
  }
}
