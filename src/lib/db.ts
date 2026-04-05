import Dexie, { Table } from 'dexie';

/**
 * src/lib/db.ts
 *
 * Local Storage layer using IndexedDB (via Dexie.js).
 * Secures data strictly on the client-side browser disk space.
 */

export interface StoredMessage {
  id?: number;
  messageId: string;
  remoteId: string;
  sender: 'me' | 'them';
  encryptedContent: string; 
  decryptedContent?: string; // Memory-cached decrypted iteration for the UI 
  timestamp: number;
  status: 'sending' | 'sent' | 'delivered' | 'read' | 'failed';
}

export class PhantomDB extends Dexie {
  messages!: Table<StoredMessage, number>;

  constructor() {
    super('PhantomLinkDB');
    // Using string UUIDs for cross-network mapping, but auto-incrementing id for efficient internal indexedDB queries
    this.version(1).stores({
      messages: '++id, messageId, remoteId, timestamp, status'
    });
  }
}

export const db = new PhantomDB();
