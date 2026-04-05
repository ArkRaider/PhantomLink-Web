"use client";

import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { WebGLShader } from '@/components/ui/web-gl-shader';
import { Progress } from '@/components/ui/progress';
import { LiquidButton } from '@/components/ui/liquid-glass-button';

export default function Guard({ children }: { children: React.ReactNode }) {
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [password, setPassword] = useState('');
  const [isFocused, setIsFocused] = useState(true);
  
  // Progress bar handshake tracking
  const [isUnlocking, setIsUnlocking] = useState(false);
  const [progress, setProgress] = useState(0);

  // Privacy Protection
  useEffect(() => {
    const handleFocus = () => setIsFocused(true);
    const handleBlur = () => setIsFocused(false);
    window.addEventListener('focus', handleFocus);
    window.addEventListener('blur', handleBlur);
    return () => {
      window.removeEventListener('focus', handleFocus);
      window.removeEventListener('blur', handleBlur);
    };
  }, []);

  const handleLogin = (e: React.FormEvent) => {
    e.preventDefault();
    if (password.toLowerCase().trim() === 'arkit') {
      setIsUnlocking(true);
      setProgress(0);
      let p = 0;
      const interval = setInterval(() => {
        p += 5; // increment progress
        setProgress(p);
        if (p >= 100) {
          clearInterval(interval);
          setTimeout(() => setIsAuthenticated(true), 250); // Small pop latency ensures 100% visualization before chat mounts WebRTC
        }
      }, 100); // 100ms * 20 ticks = 2.0 seconds completion
    } else {
      setPassword('');
    }
  };

  if (!isAuthenticated) {
    return (
      <div className="relative min-h-screen flex items-center justify-center overflow-hidden bg-black">
        <WebGLShader />
        
        <motion.div 
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.9, ease: 'easeOut' }}
          className="relative z-10 bg-black/40 backdrop-blur-xl p-10 rounded-3xl shadow-[0_0_50px_rgba(0,0,0,0.5)] border border-white/10 w-full max-w-sm text-center flex flex-col items-center"
        >
          <div className="mb-10 w-full">
            <h1 className="text-3xl font-semibold text-zinc-100 tracking-tight font-sans">Phantom<span className="text-zinc-500">Link</span></h1>
            <p className="text-zinc-500 font-medium text-[10px] tracking-widest mt-1">SECURE TERMINAL</p>
          </div>
          
          <AnimatePresence mode="wait">
            {!isUnlocking ? (
              <motion.form 
                key="form"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0, y: -10 }}
                onSubmit={handleLogin} 
                className="flex flex-col gap-6 w-full items-center"
              >
                <input 
                  type="password" 
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full bg-transparent border-b border-zinc-700 hover:border-zinc-500 focus:border-zinc-300 focus:outline-none p-3 pb-2 text-center text-zinc-100 font-bold tracking-[0.6em] transition-colors placeholder:text-zinc-800 text-lg"
                  placeholder="•••••"
                  autoFocus
                />
                
                <div className="mt-4 w-full flex justify-center">
                  <LiquidButton 
                      type="submit" 
                      disabled={!password}
                      className="text-white border border-white/20 rounded-full !w-full" 
                      size="xl"
                  >
                    Unlock
                  </LiquidButton>
                </div>
              </motion.form>
            ) : (
              <motion.div 
                key="loading"
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                className="w-full flex items-center justify-center flex-col py-6"
              >
                <Progress value={progress} className="w-full" />
                <p className="text-zinc-400 mt-5 text-[11px] font-mono lowercase tracking-widest">establishing secure link...</p>
              </motion.div>
            )}
          </AnimatePresence>
        </motion.div>
      </div>
    );
  }

  // Active Privacy Mode (Post Login) wraps children over the shader background
  return (
    <div className={`relative min-h-screen transition-all duration-[800ms] ease-in-out ${!isFocused ? 'blur-[40px] grayscale brightness-[0.25] pointer-events-none' : ''}`}>
      <WebGLShader />
      <AnimatePresence>
        {!isFocused && (
          <motion.div 
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 flex items-center justify-center pointer-events-none"
          >
             <span className="text-white text-2xl font-medium tracking-[0.2em] bg-black/80 px-10 py-5 rounded-2xl border border-white/5 shadow-2xl">
               LOCKED
             </span>
          </motion.div>
        )}
      </AnimatePresence>
      <div className="relative w-full h-full z-10">
         {children}
      </div>
    </div>
  );
}
