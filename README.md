# 🔒 PhantomLink — Zero-Knowledge Private Messenger

> A two-person, end-to-end encrypted chat application where the server is architecturally blind to your conversations. Built on the Signal Protocol, WebRTC P2P data channels, and the WebCrypto API.

---

## Table of Contents

- [Philosophy](#philosophy)
- [Architecture Overview](#architecture-overview)
- [Phase 1 — Cryptographic Foundation](#phase-1--cryptographic-foundation)
- [Phase 2 — Network Layer](#phase-2--network-layer)
- [Phase 3 — Frontend Stack](#phase-3--frontend-stack)
- [Phase 4 — Authentication & Security Hardening](#phase-4--authentication--security-hardening)
- [Phase 5 — UI/UX Design](#phase-5--uiux-design)
- [Phase 6 — Implementation Roadmap](#phase-6--implementation-roadmap)
- [Phase 7 — Deployment](#phase-7--deployment)
- [Security Threat Model](#security-threat-model)
- [Directory Structure](#directory-structure)
- [Environment Variables](#environment-variables)
- [Known Limitations & Future Work](#known-limitations--future-work)

---

## Philosophy

**Zero-Knowledge by Design.** The server never sees, stores, or has the cryptographic potential to decrypt any message. All encryption and decryption happens exclusively inside the user's browser. The signaling server's sole purpose is to introduce two peers — once connected, it is completely removed from the data path.

Three non-negotiable principles:

1. **Server blindness** — The relay server holds only ephemeral connection metadata. It never touches message content.
2. **Forward secrecy** — Every message is encrypted with a unique key derived from a ratcheting chain. Compromising one key reveals nothing about any other.
3. **Authenticity** — Both users manually verify key fingerprints out-of-band, eliminating any trust dependency on the signaling server.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                         USER A (Browser)                            │
│                                                                      │
│   WebCrypto API  ──►  Double Ratchet  ──►  WebRTC DataChannel       │
│                                                    │                 │
└────────────────────────────────────────────────────┼────────────────┘
                                                     │ Encrypted bytes only
                           ┌─────────────────────────┼────────────────┐
                           │    Signaling Relay        │ (AWS EC2)      │
                           │                          │                │
                           │   Socket.io  ─── SDP Offers/ICE only     │
                           │   Redis      ─── Sealed offline queue     │
                           │                                           │
                           └────────────────────────────────────────── ┘
                                                     │ Encrypted bytes only
┌────────────────────────────────────────────────────┼────────────────┐
│                         USER B (Browser)            │                │
│                                                     ▼                │
│   WebRTC DataChannel  ──►  Double Ratchet  ──►  WebCrypto API       │
│                                                                      │
└─────────────────────────────────────────────────────────────────────┘
```

**What the server sees:** Session tokens, timestamps, IP addresses (standard HTTPS metadata), and opaque encrypted blobs it cannot open.

**What the server never sees:** Message content, media, reaction payloads, typing indicators, read receipts, or key material.

---

## Phase 1 — Cryptographic Foundation

### 1.1 Key Agreement — X3DH (Extended Triple Diffie-Hellman)

X3DH establishes a shared secret between two users who have never communicated, without any trusted third party. Each user generates the following long-lived and one-time key pairs using the WebCrypto API:

| Key | Type | Lifetime | Purpose |
|-----|------|----------|---------|
| Identity Key (IK) | Ed25519 | Permanent | Proves who you are |
| Signed Prekey (SPK) | X25519 | Rotated weekly | Enables async handshake |
| One-Time Prekeys (OPK) | X25519 | Single-use, batch of 10 | Prevents replay attacks |

**Handshake flow:**

```
User A (Initiator)                              User B (Responder)
─────────────────                              ──────────────────
Generate ephemeral key (EK_A)
                                               Publish: IK_B, SPK_B, OPK_B (via signaling)
Fetch B's prekey bundle
Compute:
  DH1 = DH(IK_A, SPK_B)
  DH2 = DH(EK_A, IK_B)
  DH3 = DH(EK_A, SPK_B)
  DH4 = DH(EK_A, OPK_B)
  MasterSecret = HKDF(DH1 || DH2 || DH3 || DH4)
                                               Compute same MasterSecret
                                               from A's public keys
         ◄─────── Shared secret established — no server involvement ──────►
```

### 1.2 Message Encryption — Double Ratchet Algorithm

Once the shared secret is established via X3DH, every message gets its own unique encryption key through the Double Ratchet. The ratchet has two components that advance independently:

**Symmetric Ratchet (chain keys):** Advances with every message using HMAC-SHA256. Each step derives a new message key and a new chain key.

```
Chain Key (n)  ──HMAC──►  Message Key (n)   [used once, then deleted]
     │
     └──HMAC──►  Chain Key (n+1)
```

**Diffie-Hellman Ratchet (root keys):** Advances whenever a new message is received from the other party, creating a completely new chain. This is what provides **break-in recovery** — even if an attacker captures keys at one point in time, the ratchet means future messages are safe.

**Implementation location:** `src/lib/crypto/ratchet.ts` — pure TypeScript, zero dependencies, unit-tested with reference test vectors.

```typescript
// Core interfaces
interface RatchetState {
  rootKey: CryptoKey;
  sendingChainKey: CryptoKey;
  receivingChainKey: CryptoKey;
  sendingRatchetKey: CryptoKeyPair;
  receivingRatchetPublic: CryptoKey;
  sendCounter: number;
  receiveCounter: number;
  skippedMessageKeys: Map<string, CryptoKey>;
}

interface EncryptedMessage {
  header: {
    dh: JsonWebKey;        // sender's current ratchet public key
    pn: number;            // messages in previous chain
    n: number;             // message number in current chain
  };
  ciphertext: ArrayBuffer; // AES-256-GCM encrypted payload
  iv: Uint8Array;          // 12-byte random IV
  authTag: ArrayBuffer;    // included in AES-GCM output
}
```

### 1.3 Symmetric Encryption — AES-256-GCM

All message payloads are encrypted with AES-256-GCM using message keys derived from the ratchet:

- **Algorithm:** AES-256-GCM (authenticated encryption — provides both confidentiality and integrity)
- **IV:** 12 bytes, cryptographically random, never reused (enforced by the ratchet counter)
- **Additional Authenticated Data (AAD):** Message header bytes — prevents the header from being tampered with separately
- **Key derivation:** HKDF-SHA256 from ratchet chain keys

### 1.4 Out-of-Band Key Fingerprint Verification (Critical)

> ⚠️ **This step is not optional.** Without it, a compromised signaling server could perform a man-in-the-middle attack by substituting its own public keys during the X3DH handshake.

After the initial handshake, both users are shown a **Safety Number** — a 60-digit numeric fingerprint derived from both users' identity key public keys:

```typescript
async function computeSafetyNumber(
  localIdentityKey: CryptoKey,
  remoteIdentityKey: CryptoKey
): Promise<string> {
  const local = await crypto.subtle.exportKey('raw', localIdentityKey);
  const remote = await crypto.subtle.exportKey('raw', remoteIdentityKey);
  const combined = await crypto.subtle.digest('SHA-256',
    concatBuffers(local, remote)
  );
  // Format as 12 groups of 5 digits
  return formatFingerprint(new Uint8Array(combined));
}
```

**Verification ritual:** Both users call each other (voice or video) and read their Safety Numbers aloud. If they match on both screens, the connection is authenticated. Once verified, mark the session as verified and display a persistent badge.

---

## Phase 2 — Network Layer

### 2.1 WebRTC DataChannel (Primary Data Path)

WebRTC DataChannels provide a direct browser-to-browser connection. The DataChannel itself is DTLS-encrypted by the browser — this is a second layer of encryption on top of our application-level encryption (defense in depth).

**DataChannel configuration:**

```typescript
const dataChannel = peerConnection.createDataChannel('phantom-messages', {
  ordered: true,           // preserve message order
  maxRetransmits: 10,      // retry up to 10 times before dropping
  protocol: 'phantom-v1', // custom protocol identifier
});
```

**Why native WebRTC, not Simple-Peer:** Simple-Peer is unmaintained (last commit 2021) with open CVEs. The native WebRTC API (`RTCPeerConnection`, `RTCDataChannel`) is well-supported in all modern browsers. The surface area you need is approximately 200 lines of code.

**Message size limit:** WebRTC DataChannel has a practical message size limit of ~256KB. For file transfers, implement chunking (see Phase 3).

### 2.2 Signaling Server (Connection Bootstrap Only)

The signaling server is a minimal Node.js/Socket.io relay. Its only function is to exchange SDP (Session Description Protocol) offers/answers and ICE candidates between the two peers so they can find each other and negotiate a direct connection. Once WebRTC connects, it is not involved.

**Signaling server responsibilities:**
- Exchange SDP offer/answer between peers
- Relay ICE candidates during connection negotiation
- Publish/deliver prekey bundles for X3DH
- Hold sealed offline message envelopes (max 7 days TTL via Redis)
- Rate-limit connections and enforce the allowlist of two account IDs

**What the signaling server explicitly does NOT do:**
- Log message content
- Store session keys
- Have any decryption capability

**Tech:** Node.js 20 + Express + Socket.io 4 + Redis (for offline queue) + Let's Encrypt SSL

### 2.3 NAT Traversal — STUN & TURN

Most users are behind NATs (routers) that block direct inbound connections. ICE (Interactive Connectivity Establishment) handles this automatically using STUN and TURN:

| Server Type | When Used | Cost |
|-------------|-----------|------|
| STUN (Google public) | ~80% of cases — symmetric NATs with port mapping | Free |
| TURN (self-hosted Coturn on EC2) | ~20% of cases — strict corporate/carrier-grade NATs | Bandwidth cost |

**STUN/TURN configuration:**

```typescript
const iceServers = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
  {
    urls: 'turn:your-ec2-ip:3478',
    username: process.env.TURN_USERNAME,
    credential: process.env.TURN_CREDENTIAL,
  },
];
```

**Coturn** should be installed on the same EC2 instance as the signaling server. Configure with time-limited credentials so they expire automatically.

### 2.4 Offline Message Queue (Sealed-Sender Envelopes)

If the recipient is offline when a message is sent, the sender encrypts the message normally (Double Ratchet) and sends the resulting ciphertext to the signaling server as a sealed envelope. The server:

1. Stores the opaque ciphertext in Redis with a 7-day TTL
2. Delivers it the next time the recipient connects
3. Deletes it immediately upon confirmed delivery

The server never has a key to open the envelope. Implement delivery acknowledgment so the sender knows the message was received.

---

## Phase 3 — Frontend Stack

### 3.1 Core Technologies

| Layer | Technology | Rationale |
|-------|------------|-----------|
| Framework | Next.js 14 (App Router) | RSC for layout, client components for crypto |
| State | Zustand | Lightweight, no boilerplate, easy to scope per-feature |
| Animations | Framer Motion | `AnimatePresence` for message entry/exit, spring physics |
| Icons | Lucide React | Consistent, tree-shakable |
| Local DB | Dexie.js (IndexedDB) | Typed wrapper, supports complex queries on message history |
| Styling | Tailwind CSS | Utility-first, JIT compiler keeps bundle small |
| Crypto | Web Worker + WebCrypto | Off main thread — UI stays smooth during encrypt/decrypt |
| Serialization | protobufjs | Binary messages — smaller than JSON, harder to sniff |

### 3.2 Zustand Store Architecture

```typescript
// stores/useCryptoStore.ts
interface CryptoStore {
  ratchetState: RatchetState | null;
  identityKeyPair: CryptoKeyPair | null;
  sessionVerified: boolean;
  safetyNumber: string | null;
  initializeSession: (remotePreKeyBundle: PreKeyBundle) => Promise<void>;
  encryptMessage: (plaintext: string) => Promise<EncryptedMessage>;
  decryptMessage: (msg: EncryptedMessage) => Promise<string>;
}

// stores/useChatStore.ts
interface ChatStore {
  messages: Message[];
  connectionState: 'disconnected' | 'signaling' | 'connected' | 'locked';
  typingIndicator: boolean;
  addMessage: (msg: Message) => void;
  setTyping: (typing: boolean) => void;
}
```

### 3.3 Web Worker for Cryptography

Crypto operations (especially during Double Ratchet initialization) are CPU-intensive. Running them on the main thread causes UI jank. All WebCrypto calls must run in a dedicated Worker:

```typescript
// workers/crypto.worker.ts
self.onmessage = async (event) => {
  const { type, payload } = event.data;
  switch (type) {
    case 'ENCRYPT':
      const encrypted = await encryptMessage(payload);
      self.postMessage({ type: 'ENCRYPTED', payload: encrypted });
      break;
    case 'DECRYPT':
      const decrypted = await decryptMessage(payload);
      self.postMessage({ type: 'DECRYPTED', payload: decrypted });
      break;
  }
};
```

### 3.4 Dexie.js Schema — Local Encrypted Message Store

Messages are stored **encrypted at rest** in IndexedDB. The decryption key lives only in `sessionStorage` (wiped on tab close):

```typescript
// lib/db.ts
import Dexie, { Table } from 'dexie';

interface StoredMessage {
  id: string;
  timestamp: number;
  encryptedPayload: string;  // base64 AES-GCM ciphertext
  iv: string;                // base64 IV
  direction: 'sent' | 'received';
  delivered: boolean;
  read: boolean;
}

class PhantomDB extends Dexie {
  messages!: Table<StoredMessage>;

  constructor() {
    super('PhantomDB');
    this.version(1).stores({
      messages: '++id, timestamp, direction, delivered, read',
    });
  }
}

export const db = new PhantomDB();
```

### 3.5 Real-Time Features (All Over DataChannel)

All of these are transmitted as encrypted protobuf messages over the WebRTC DataChannel. The server never sees any of them:

```protobuf
// messages.proto
syntax = "proto3";

enum MessageType {
  TEXT = 0;
  FILE_CHUNK = 1;
  REACTION = 2;
  TYPING_START = 3;
  TYPING_STOP = 4;
  READ_RECEIPT = 5;
  DELIVERY_ACK = 6;
  RATCHET_ADVANCE = 7;
}

message Envelope {
  MessageType type = 1;
  bytes payload = 2;
  int64 timestamp = 3;
  string id = 4;
}

message TextPayload {
  string content = 1;
  optional string reply_to_id = 2;
}

message ReactionPayload {
  string message_id = 1;
  string emoji = 2;   // unicode codepoint string
  bool removed = 3;
}

message FileChunk {
  string transfer_id = 1;
  int32 chunk_index = 2;
  int32 total_chunks = 3;
  bytes data = 4;
  string filename = 5;     // only in chunk 0
  string mime_type = 6;    // only in chunk 0
  int64 total_bytes = 7;   // only in chunk 0
}
```

### 3.6 File Transfer (Chunked + Encrypted)

WebRTC DataChannel has a ~256KB message size limit. Large files must be chunked:

1. Strip metadata with `exifr` (GPS, device info, timestamps)
2. Encrypt the entire file with AES-256-GCM (one key per transfer, derived from ratchet)
3. Split the ciphertext into 64KB chunks
4. Send chunks sequentially over DataChannel with index + transfer ID
5. Recipient reassembles chunks in order, decrypts the full file, offers download

---

## Phase 4 — Authentication & Security Hardening

### 4.1 Authentication — WebAuthn Passkeys (No Passwords)

Replace password-based auth entirely with WebAuthn passkeys. On supported devices (iOS Face ID, Android biometrics, Windows Hello, hardware security keys) this gives phishing-resistant, device-bound authentication:

```typescript
// Registration (first time)
const credential = await navigator.credentials.create({
  publicKey: {
    challenge: serverChallenge,
    rp: { name: 'PhantomLink', id: window.location.hostname },
    user: { id: userId, name: userHandle, displayName: userHandle },
    pubKeyCredParams: [{ alg: -7, type: 'public-key' }], // ES256
    authenticatorSelection: {
      authenticatorAttachment: 'platform', // device biometric only
      userVerification: 'required',
      residentKey: 'required',
    },
  },
});

// Authentication (every session)
const assertion = await navigator.credentials.get({
  publicKey: {
    challenge: serverChallenge,
    rpId: window.location.hostname,
    userVerification: 'required',
  },
});
```

**Server-side:** Use `@simplewebauthn/server` to verify registration and authentication ceremonies. Store only the public key credential — never any biometric data.

**Allowlist enforcement:** The signaling server checks credentials against a hardcoded list of two user IDs (`ALLOWED_USER_IDS` environment variable). Any authentication attempt from a third user is rejected at the server level before any handshake occurs.

### 4.2 Session Key Management

| Location | What's Stored | Cleared When |
|----------|---------------|--------------|
| `sessionStorage` | Ratchet state, session symmetric keys | Tab closes |
| `IndexedDB` | Encrypted message history | Manual wipe / device wipe |
| Memory (JS variable) | Active WebCrypto `CryptoKey` objects | Page unload |
| Anywhere on server | Nothing | N/A |

> The consequence of this design: closing the tab ends the session. Keys are gone. The next session starts a new ratchet. This is intentional.

### 4.3 Auto-Lock & Panic Lock

**Auto-lock:** If the app is inactive for 5 minutes, it blurs the UI and requires biometric re-authentication before revealing content.

**Panic lock:** `Cmd+Shift+L` (Mac) / `Ctrl+Shift+L` (Windows/Linux) instantly locks the app. Implement as a global `keydown` listener that fires before any other handler.

```typescript
useEffect(() => {
  const handlePanic = (e: KeyboardEvent) => {
    if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key === 'L') {
      e.preventDefault();
      lockSession();
    }
  };
  window.addEventListener('keydown', handlePanic, { capture: true });
  return () => window.removeEventListener('keydown', handlePanic, { capture: true });
}, []);
```

### 4.4 Content Security Policy (CSP)

Set strict CSP headers in `next.config.js` to prevent XSS:

```javascript
const ContentSecurityPolicy = `
  default-src 'self';
  script-src 'self';
  style-src 'self' 'unsafe-inline';
  connect-src 'self' wss://your-signaling-server.com;
  img-src 'self' blob: data:;
  media-src 'self' blob:;
  worker-src 'self' blob:;
  frame-ancestors 'none';
  base-uri 'self';
  form-action 'self';
`;
```

### 4.5 Subresource Integrity (SRI)

Any external script (if any are used) must have an `integrity` attribute with its SHA-384 hash. In practice: **use no external scripts**. All dependencies should be bundled.

### 4.6 Additional Hardening Checklist

- [ ] `X-Frame-Options: DENY` — prevents clickjacking
- [ ] `X-Content-Type-Options: nosniff` — prevents MIME sniffing
- [ ] `Strict-Transport-Security: max-age=63072000; includeSubDomains` — HSTS
- [ ] `Referrer-Policy: no-referrer` — no referrer headers on navigation
- [ ] `Permissions-Policy: camera=(), microphone=(), geolocation=()` — restrict browser APIs
- [ ] Disable Next.js default `X-Powered-By` header (`poweredByHeader: false` in `next.config.js`)
- [ ] Rate limit all signaling server endpoints (10 req/min per IP)
- [ ] Verify CORS origin on signaling server — only allow your Vercel domain

---

## Phase 5 — UI/UX Design

### 5.1 Design Direction

**Aesthetic:** Refined dark luxury. The UI should feel like an encrypted vault, not a consumer chat app. Think: deep navy/charcoal backgrounds, monospace accents, tight typographic hierarchy, subtle green/teal status indicators that echo terminal aesthetics.

**Font pairing:**
- Display / headers: `JetBrains Mono` or `IBM Plex Mono` — monospace for an intentional "secure terminal" feel
- Body / messages: `Inter` or `Geist` — readable at small sizes

### 5.2 Component Breakdown

**Message bubble:** No heavy glassmorphism on every bubble — it tanks GPU performance on mobile. Use it only on the floating toolbar and sidebar. Message bubbles should be flat with a subtle left-border accent that changes color by sender.

**Connection status indicator:** A persistent pill at the top of the screen showing:
- 🟢 `Connected · E2E Verified` — P2P tunnel up, fingerprints verified
- 🟡 `Connected · Unverified` — P2P tunnel up, fingerprints not yet compared
- 🔴 `Disconnected` — no active DataChannel

**Safety number screen:** A dedicated full-screen modal showing the 60-digit Safety Number in a monospace grid format. A "Mark as Verified" button that requires explicit confirmation. Once verified, this screen is accessible from settings for re-verification.

### 5.3 Framer Motion Animations

```typescript
// Message entry animation
const messageVariants = {
  initial: { opacity: 0, y: 12, scale: 0.97 },
  animate: { opacity: 1, y: 0, scale: 1, transition: { duration: 0.18, ease: 'easeOut' } },
  exit: { opacity: 0, scale: 0.95, transition: { duration: 0.1 } },
};

// Use AnimatePresence to animate messages leaving (e.g., on delete)
<AnimatePresence mode="popLayout">
  {messages.map(msg => (
    <motion.div key={msg.id} variants={messageVariants} initial="initial" animate="animate" exit="exit">
      <MessageBubble message={msg} />
    </motion.div>
  ))}
</AnimatePresence>
```

### 5.4 Dynamic Background

A CSS-only animated mesh gradient that shifts subtly based on time of day — warm amber tones in the morning, cooler blue-gray at night. Implemented as a `before` pseudo-element on the root container using CSS custom properties updated by a `requestAnimationFrame` loop. No JavaScript animation library needed.

---

## Phase 6 — Implementation Roadmap

### Week 1–2 — Cryptographic Core

**Goal:** A standalone TypeScript module, fully unit-tested, that implements the complete Signal Protocol.

- [ ] Set up Next.js 14 project with TypeScript, ESLint, Prettier
- [ ] Implement `generateIdentityKeyPair()`, `generatePreKeyBundle()`, `publishPreKeyBundle()`
- [ ] Implement X3DH initiator and responder sides
- [ ] Implement Double Ratchet: `ratchetEncrypt()`, `ratchetDecrypt()`, `advanceDHRatchet()`
- [ ] Implement `computeSafetyNumber()` for fingerprint verification
- [ ] Write comprehensive unit tests with reference test vectors (Jest)
- [ ] Set up Web Worker and wrap crypto functions with Worker messaging

**Do not proceed until:** Every crypto unit test passes, including out-of-order message delivery and skipped message key scenarios.

### Week 3 — Signaling Server

**Goal:** Two browser tabs can discover each other and establish a verified WebRTC DataChannel.

- [ ] Scaffold Node.js + Express + Socket.io server
- [ ] Implement prekey bundle publish/fetch endpoints
- [ ] Implement WebRTC signaling rooms (SDP offer/answer relay, ICE candidate relay)
- [ ] Implement WebAuthn registration and authentication endpoints (using `@simplewebauthn/server`)
- [ ] Add Redis for offline envelope queue (with 7-day TTL)
- [ ] Implement allowlist enforcement (exactly two user IDs)
- [ ] Add rate limiting (express-rate-limit)
- [ ] Test: two browser tabs exchange a plaintext DataChannel message

### Week 4 — Encrypted DataChannel

**Goal:** End-to-end encrypted messages flow between two browser tabs. Server sees nothing.

- [ ] Integrate crypto Web Worker with WebRTC DataChannel
- [ ] Implement protobuf message serialization (`messages.proto`)
- [ ] Full encrypted message round trip: type → encrypt → transmit → receive → decrypt → display
- [ ] Implement offline envelope delivery (send while recipient offline, deliver on reconnect)
- [ ] Test key fingerprint verification flow end-to-end
- [ ] Test out-of-order message delivery (disconnect, buffer, reconnect)

### Week 5 — Core UI

**Goal:** A functional, beautiful chat interface with persistent local history.

- [ ] Build layout: sidebar (connection status, settings) + message thread + input bar
- [ ] Implement Dexie.js schema and encrypted local storage
- [ ] Add Framer Motion message animations (`AnimatePresence`)
- [ ] Implement WebAuthn login/registration flows
- [ ] Implement Safety Number verification screen
- [ ] Add connection state UI (connected/disconnected/locked indicators)
- [ ] Implement auto-lock (5 min inactivity) and panic lock (`Ctrl+Shift+L`)

### Week 6 — Advanced Features

**Goal:** The app feels complete and polished.

- [ ] Typing indicators (send `TYPING_START` / `TYPING_STOP` over DataChannel)
- [ ] Read receipts and delivery acknowledgments
- [ ] Message reactions (tap/click to react, sync reactions over DataChannel)
- [ ] Reply-to threading (store `reply_to_id` in message payload)
- [ ] File transfer with chunking, Exif stripping, progress bar
- [ ] Dynamic time-of-day background
- [ ] Message search (client-side only, decrypts locally, searches in-memory)

### Week 7 — Security Hardening

**Goal:** The application is resistant to the threats in the threat model.

- [ ] Configure strict CSP headers in `next.config.js` and `vercel.json`
- [ ] Add all security response headers (HSTS, X-Frame-Options, etc.)
- [ ] Audit all dependencies with `npm audit` — resolve critical/high severities
- [ ] Verify that no plaintext ever touches the network (use browser DevTools → Network tab with WebSocket inspector)
- [ ] Verify that closing the tab wipes all session keys (check sessionStorage and memory)
- [ ] Load test the signaling server (k6 or autocannon)
- [ ] Verify Coturn relay works across different NAT types (use a mobile hotspot to simulate)

### Week 8 — Deployment & Final Testing

**Goal:** Production deployment, stable and monitored.

- [ ] Deploy Next.js frontend to Vercel
- [ ] Set up Vercel environment variables
- [ ] Launch EC2 t3.micro, install Node.js 20, Redis, Coturn, Nginx
- [ ] Obtain SSL certificate via Certbot (Let's Encrypt) for signaling server domain
- [ ] Configure Nginx as reverse proxy in front of Socket.io server
- [ ] Configure Coturn with time-limited credentials
- [ ] Test end-to-end on real devices (different networks, different NAT types)
- [ ] Set up uptime monitoring (UptimeRobot or Better Uptime) on signaling server
- [ ] Set up error logging on signaling server (Pino + Axiom or similar)

---

## Phase 7 — Deployment

### Frontend — Vercel

```bash
# Deploy
vercel --prod

# Required environment variables in Vercel dashboard:
NEXT_PUBLIC_SIGNALING_URL=wss://signal.yourdomain.com
NEXT_PUBLIC_STUN_URL=stun:stun.l.google.com:19302
NEXT_PUBLIC_TURN_URL=turn:turn.yourdomain.com:3478
```

### Signaling Server — AWS EC2

**Recommended instance:** `t3.micro` (1 vCPU, 1GB RAM) — sufficient for exactly two users.

```bash
# Initial server setup (Ubuntu 22.04)
sudo apt update && sudo apt upgrade -y
sudo apt install -y nodejs npm redis-server nginx certbot python3-certbot-nginx coturn

# Clone and start signaling server
git clone https://github.com/you/phantomlink-signal
cd phantomlink-signal
npm install
npm run build

# Use PM2 for process management
npm install -g pm2
pm2 start dist/server.js --name phantom-signal
pm2 save
pm2 startup
```

**Nginx configuration (`/etc/nginx/sites-available/signal`):**
```nginx
server {
    listen 443 ssl;
    server_name signal.yourdomain.com;

    ssl_certificate /etc/letsencrypt/live/signal.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/signal.yourdomain.com/privkey.pem;

    location / {
        proxy_pass http://localhost:3001;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

**SSL certificate:**
```bash
sudo certbot --nginx -d signal.yourdomain.com
# Set up auto-renewal
echo "0 0,12 * * * root certbot renew --quiet" | sudo tee /etc/cron.d/certbot-renew
```

---

## Security Threat Model

| Threat | Mitigation |
|--------|------------|
| Server compromise | Server never has keys. Ciphertext is computationally opaque. |
| MITM on signaling server | Out-of-band Safety Number verification catches key substitution. |
| Stolen device | Auto-lock + biometric re-auth. Session keys in sessionStorage (wiped on lock). |
| Replay attacks | One-time prekeys consumed per session. Message counters in ratchet headers. |
| Future key compromise | Double Ratchet forward secrecy. Old message keys deleted after use. |
| Past traffic capture | Break-in recovery via DH ratchet advance on each reply. |
| XSS | Strict CSP with no `unsafe-eval`. All crypto in Web Worker. |
| Offline snooping | Offline envelopes are encrypted ciphertext; server has no decryption key. |
| Metadata analysis | Server sees connection timing and IP addresses. Cannot be fully mitigated without Tor. |

**Out of scope (known limitations):**
- Endpoint compromise (malware on the device). Once the device is compromised, no application-level security helps.
- IP address metadata. The signaling server knows both users' IP addresses. Use a VPN if this is a concern.
- Traffic analysis (timing, packet sizes). Not addressed by this architecture.

---

## Directory Structure

```
phantomlink/
├── src/
│   ├── app/                        # Next.js App Router
│   │   ├── (auth)/
│   │   │   ├── register/page.tsx   # WebAuthn registration
│   │   │   └── login/page.tsx      # WebAuthn authentication
│   │   ├── chat/
│   │   │   └── page.tsx            # Main chat interface
│   │   └── layout.tsx
│   ├── components/
│   │   ├── chat/
│   │   │   ├── MessageThread.tsx
│   │   │   ├── MessageBubble.tsx
│   │   │   ├── InputBar.tsx
│   │   │   ├── TypingIndicator.tsx
│   │   │   └── ReactionPicker.tsx
│   │   ├── connection/
│   │   │   ├── StatusPill.tsx
│   │   │   └── SafetyNumberModal.tsx
│   │   └── ui/                     # Primitives (Button, Modal, etc.)
│   ├── lib/
│   │   ├── crypto/
│   │   │   ├── x3dh.ts             # X3DH key agreement
│   │   │   ├── ratchet.ts          # Double Ratchet algorithm
│   │   │   ├── aes.ts              # AES-256-GCM helpers
│   │   │   ├── hkdf.ts             # HKDF key derivation
│   │   │   └── fingerprint.ts      # Safety Number computation
│   │   ├── webrtc/
│   │   │   ├── connection.ts       # RTCPeerConnection management
│   │   │   ├── datachannel.ts      # DataChannel send/receive
│   │   │   └── signaling.ts        # Socket.io signaling client
│   │   ├── proto/
│   │   │   ├── messages.proto
│   │   │   └── messages.js         # protobufjs compiled output
│   │   └── db.ts                   # Dexie.js schema
│   ├── stores/
│   │   ├── useCryptoStore.ts
│   │   ├── useChatStore.ts
│   │   └── useConnectionStore.ts
│   └── workers/
│       └── crypto.worker.ts        # Web Worker for crypto ops
├── signal-server/                  # Separate Node.js project
│   ├── src/
│   │   ├── server.ts               # Express + Socket.io
│   │   ├── auth.ts                 # WebAuthn verification
│   │   ├── prekeys.ts              # Prekey bundle storage/delivery
│   │   ├── queue.ts                # Redis offline envelope queue
│   │   └── allowlist.ts            # Two-user enforcement
│   └── package.json
├── next.config.js
├── vercel.json
└── README.md
```

---

## Environment Variables

### Frontend (`.env.local`)

```bash
NEXT_PUBLIC_SIGNALING_URL=wss://signal.yourdomain.com
NEXT_PUBLIC_STUN_URL=stun:stun.l.google.com:19302
NEXT_PUBLIC_TURN_URL=turn:turn.yourdomain.com:3478
NEXT_PUBLIC_TURN_USERNAME=your-turn-username
NEXT_PUBLIC_TURN_CREDENTIAL=your-turn-credential
```

### Signaling Server (`.env`)

```bash
PORT=3001
REDIS_URL=redis://localhost:6379
ALLOWED_USER_IDS=user_id_one,user_id_two
TURN_SECRET=your-coturn-shared-secret
JWT_SECRET=your-session-jwt-secret
CORS_ORIGIN=https://your-vercel-app.vercel.app
NODE_ENV=production
```

---

## Known Limitations & Future Work

**Current limitations:**
- No group chat. The Double Ratchet is a two-party protocol by design.
- No push notifications. The app must be open to receive messages. Adding web push would require the signaling server to send notifications, which leaks timing metadata to it.
- IP addresses are visible to the signaling server. Use a VPN if both parties are security-conscious about this.
- No message deletion / disappearing messages. Implementable as a future feature — send a `DELETE` message type over DataChannel that triggers local DB deletion on both ends.

**Potential future additions:**
- Disappearing messages with configurable timer
- Voice/video calls using WebRTC media tracks (completely separate from the DataChannel)
- Multi-device support (complex — requires a key distribution protocol extension)
- Tor hidden service for the signaling server to eliminate IP metadata

---

*Built with paranoia. Reviewed with skepticism. Use with care.*