"use client";

import { useEffect, useState, useRef, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { useChatStore } from '@/stores/useChatStore';
import { useWebRTC } from '@/hooks/useWebRTC';

export default function ChatPage() {
  const { messages, sendMessage, loadMessages, addIncomingMessage } = useChatStore();
  const [inputText, setInputText] = useState('');
  const messagesEndRef = useRef<HTMLDivElement>(null);

  const handleIncomingMessage = useCallback((data: string) => {
      try {
        addIncomingMessage(data, atob(data));
      } catch(e) {
        addIncomingMessage(data, data);
      }
  }, [addIncomingMessage]);

  const { status, sendEncryptedMessage } = useWebRTC('', 'arkit', handleIncomingMessage);
  const handshakeComplete = status === 'connected';

  useEffect(() => {
    loadMessages();
  }, [loadMessages]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputText.trim() || !handshakeComplete) return;
    
    // Transmit Base64 over the Network instantly
    const ciphertext = btoa(inputText);
    sendEncryptedMessage(ciphertext);
    
    // Sync React Local State
    await sendMessage(inputText, async () => {
      return ciphertext; 
    });
    setInputText('');
  };

  return (
    <div className="flex flex-col h-screen max-w-2xl mx-auto p-4 sm:p-6 w-full">
      
      {/* Handshake Success Banner */}
      <AnimatePresence>
        {handshakeComplete && (
          <motion.div 
            initial={{ opacity: 0, y: -20, filter: 'blur(5px)' }}
            animate={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
            exit={{ opacity: 0, scale: 0.95 }}
            transition={{ type: "spring", stiffness: 300, damping: 25 }}
            className="mt-6 bg-zinc-900/40 backdrop-blur-md border border-zinc-700/30 text-zinc-300 px-6 py-2.5 rounded-full flex items-center justify-center gap-3 shadow-2xl shadow-black mx-auto mb-6 shrink-0 relative overflow-hidden"
          >
            <span className="text-sm font-semibold tracking-[0.1em] uppercase">P2P Link Secured</span>
            <div className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse border border-emerald-900 shadow-[0_0_8px_rgba(52,211,153,0.8)]"></div>
          </motion.div>
        )}
      </AnimatePresence>

      {!handshakeComplete && (
         <div className="mt-10 text-center text-zinc-500 font-mono tracking-widest text-[10px] uppercase py-4 shrink-0 flex items-center justify-center gap-3">
            <span className="w-4 h-4 border border-zinc-700 border-t-zinc-400 rounded-full animate-spin"></span>
             negotiating peer channel...
         </div>
      )}

      {/* Messages */}
      <div className="flex-1 overflow-y-auto space-y-4 pb-6 px-1 custom-scrollbar flex flex-col justify-start mt-2">
        <AnimatePresence initial={false}>
          {messages.map((msg) => (
            <motion.div
              key={msg.messageId}
              initial={{ opacity: 0, scale: 0.95, y: 15 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              layout
              transition={{ type: "spring", stiffness: 400, damping: 28 }}
              className={`flex ${msg.sender === 'me' ? 'justify-end' : 'justify-start'}`}
            >
              <div 
                className={`max-w-[80%] p-3.5 backdrop-blur-md shadow-lg border relative ${
                  msg.sender === 'me' 
                  ? 'bg-zinc-800/80 text-zinc-100 rounded-[1.5rem] rounded-br-[4px] border-zinc-700/50 shadow-black/20' 
                  : 'bg-zinc-900/60 text-zinc-300 rounded-[1.5rem] rounded-bl-[4px] border-zinc-800/80 shadow-black/20'
                }`}
              >
                <p className="text-[14.5px] leading-relaxed font-normal tracking-wide">
                  {msg.decryptedContent || msg.encryptedContent}
                </p>
                <div className={`text-[9px] mt-1.5 flex justify-end items-center gap-1.5 font-bold tracking-widest ${msg.sender === 'me' ? 'text-zinc-500' : 'text-zinc-600'}`}>
                   {new Date(msg.timestamp).toLocaleTimeString([], {hour: '2-digit', minute:'2-digit'})}
                   {msg.sender === 'me' && msg.status === 'sent' && (
                     <motion.svg initial={{ scale: 0 }} animate={{ scale: 1 }} className="w-3 h-3 text-zinc-400" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.5} d="M5 13l4 4L19 7" /></motion.svg>
                   )}
                </div>
              </div>
            </motion.div>
          ))}
        </AnimatePresence>
        <div ref={messagesEndRef} />
      </div>

      {/* Input Form */}
      <div className="shrink-0 pt-4 pb-4">
        <form onSubmit={handleSend} className="relative flex items-center group">
          <input
            type="text"
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            disabled={!handshakeComplete}
            placeholder={handshakeComplete ? "Message..." : "Waiting for peer..."}
            className="w-full bg-zinc-900/60 backdrop-blur-xl border border-zinc-700/40 text-zinc-100 placeholder:text-zinc-600 p-4 pl-6 pr-14 rounded-full shadow-2xl focus:outline-none focus:ring-1 focus:ring-zinc-500 transition-all font-medium text-sm disabled:opacity-50"
          />
          <button 
            type="submit" 
            disabled={!inputText.trim() || !handshakeComplete}
            className="absolute right-2 bg-zinc-100 hover:bg-white text-zinc-950 p-2.5 rounded-full transition-all shadow-xl disabled:opacity-30 disabled:cursor-not-allowed hover:scale-105 active:scale-95 flex items-center justify-center"
          >
            <svg className="w-4 h-4 translate-x-px" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={3} d="M14 5l7 7m0 0l-7 7m7-7H3" />
            </svg>
          </button>
        </form>
      </div>
    </div>
  );
}
