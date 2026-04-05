import { create } from 'zustand';
import { db, StoredMessage } from '../lib/db';

/**
 * src/stores/useChatStore.ts
 *
 * Global state manager orchestrating the local Db, pending network buffers,
 * and the actual UI representations.
 */

interface ChatState {
  messages: StoredMessage[];
  handshakeComplete: boolean;
  setHandshakeComplete: (status: boolean) => void;
  loadMessages: () => Promise<void>;
  addIncomingMessage: (encryptedContent: string, decryptedContent: string) => Promise<void>;
  sendMessage: (content: string, encryptFn: (c: string) => Promise<string>) => Promise<void>;
}

export const useChatStore = create<ChatState>((set, get) => ({
  messages: [],
  handshakeComplete: false,
  
  setHandshakeComplete: (status) => set({ handshakeComplete: status }),

  loadMessages: async () => {
    // Await hydration of existing indexedDb history
    const msgs = await db.messages.orderBy('timestamp').toArray();
    set({ messages: msgs });
  },

  addIncomingMessage: async (encryptedContent, decryptedContent) => {
    const msgId = crypto.randomUUID();
    const msg: StoredMessage = {
      messageId: msgId,
      remoteId: 'Peer_B',
      sender: 'them',
      encryptedContent,
      decryptedContent,
      timestamp: Date.now(),
      status: 'delivered'
    };
    
    // Commit to disk first, then trigger react render
    await db.messages.add(msg);
    set((state) => ({ messages: [...state.messages, msg] }));
  },

  sendMessage: async (content, encryptFn) => {
    const id = crypto.randomUUID();
    const tempMsg: StoredMessage = {
      messageId: id,
      remoteId: 'Peer_B',
      sender: 'me',
      encryptedContent: 'ENCRYPTING...',
      decryptedContent: content,
      timestamp: Date.now(),
      status: 'sending'
    };
    
    // Optimistic UI propagation for Snappy UX
    set((state) => ({ messages: [...state.messages, tempMsg] }));
    
    try {
      // Defer to WebWorker cryptography or AES routines
      const encryptedContent = await encryptFn(content);
      const finalMsg = { ...tempMsg, encryptedContent, status: 'sent' as const };
      
      // Save permanently
      await db.messages.add(finalMsg);
      
      // Update real state
      set((state) => ({
        messages: state.messages.map(m => m.messageId === id ? finalMsg : m)
      }));
    } catch (err) {
      console.error('[Store] Send Failure', err);
      set((state) => ({
        messages: state.messages.map(m => m.messageId === id ? { ...m, status: 'failed' as const } : m)
      }));
    }
  }
}));
