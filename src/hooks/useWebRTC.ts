import { useEffect, useRef, useState, useCallback } from 'react';
import { io, Socket } from 'socket.io-client';

export function useWebRTC(signalingUrl: string, vaultId: string, onMessageReceived: (data: string) => void) {
  const [status, setStatus] = useState<'disconnected' | 'signaling' | 'connected'>('disconnected');
  const socketRef = useRef<Socket | null>(null);
  const pcRef = useRef<RTCPeerConnection | null>(null);
  const dcRef = useRef<RTCDataChannel | null>(null);

  const onMessageRef = useRef(onMessageReceived);
  useEffect(() => {
    onMessageRef.current = onMessageReceived;
  }, [onMessageReceived]);

  const startCall = useCallback(async () => {
    const pc = pcRef.current;
    const socket = socketRef.current;
    if (!pc || !socket) return;
    
    const dc = pc.createDataChannel('phantom-messages', {
      ordered: true,
      maxRetransmits: 10,
    });
    
    dc.onopen = () => setStatus('connected');
    dc.onclose = () => setStatus('disconnected');
    dc.onmessage = (event) => {
       if (onMessageRef.current) onMessageRef.current(event.data);
    };
    dcRef.current = dc;

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    socket.emit('webrtc_offer', offer);
  }, []);

  useEffect(() => {
    const targetUrl = process.env.NEXT_PUBLIC_SIGNAL_SERVER || signalingUrl || 'http://localhost:3001';
    socketRef.current = io(targetUrl, { 
      transports: ['websocket', 'polling'],
      query: { vault: vaultId }
    });
    const socket = socketRef.current;

    socket.on('connect', () => setStatus('signaling'));

    const pc = new RTCPeerConnection({
      iceServers: [
        { urls: 'stun:stun.l.google.com:19302' }, 
        { urls: 'stun:stun1.l.google.com:19302' },
        { urls: 'stun:stun2.l.google.com:19302' },
        { urls: 'stun:stun3.l.google.com:19302' },
        { urls: 'stun:stun4.l.google.com:19302' }
      ]
    });
    pcRef.current = pc;

    pc.onicecandidate = (event) => {
      if (event.candidate) {
        socket.emit('webrtc_ice_candidate', event.candidate);
      }
    };

    pc.ondatachannel = (event) => {
      const channel = event.channel;
      dcRef.current = channel;
      channel.onopen = () => setStatus('connected');
      channel.onclose = () => setStatus('disconnected');
      channel.onmessage = (ev) => {
        if (onMessageRef.current) onMessageRef.current(ev.data);
      };
    };

    const candidateQueue: RTCIceCandidateInit[] = [];

    const flushQueue = async () => {
      while(candidateQueue.length > 0) {
        const candidate = candidateQueue.shift();
        if (candidate) {
           try { await pc.addIceCandidate(new RTCIceCandidate(candidate)); } 
           catch(e) { /* ignore silently */ }
        }
      }
    };

    socket.on('peer_joined', () => startCall());

    socket.on('webrtc_offer', async (offer) => {
      try {
        await pc.setRemoteDescription(new RTCSessionDescription(offer));
        await flushQueue(); 
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        socket.emit('webrtc_answer', answer);
      } catch (err) { }
    });

    socket.on('webrtc_answer', async (answer) => {
      try {
        await pc.setRemoteDescription(new RTCSessionDescription(answer));
        await flushQueue();
      } catch (err) { }
    });

    socket.on('webrtc_ice_candidate', async (candidate) => {
      try {
        if (pc.remoteDescription) {
          await pc.addIceCandidate(new RTCIceCandidate(candidate));
        } else {
          candidateQueue.push(candidate);
        }
      } catch (err) { }
    });

    socket.on('peer_disconnected', () => setStatus('signaling'));

    return () => {
      pc.close();
      socket.disconnect();
    };
  }, [signalingUrl, vaultId, startCall]);

  const sendEncryptedMessage = useCallback((data: string | ArrayBuffer) => {
    if (dcRef.current?.readyState === 'open') {
      dcRef.current.send(data as any);
    }
  }, []);

  return { status, sendEncryptedMessage };
}
