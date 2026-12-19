import React, { createContext, useContext, useEffect, useRef, useState, useCallback } from 'react';

/* One WebSocket to /ws/alerts for the whole app, reconnecting with backoff.
   Pages call useLiveAlerts(handler) to react to NEW_ALERTS messages. */
const LiveContext = createContext({ connected: false, subscribe: () => () => {}, recent: [] });

export function LiveProvider({ children }) {
  const [connected, setConnected] = useState(false);
  const [recent, setRecent] = useState([]);          // last few messages, newest first
  const listeners = useRef(new Set());

  useEffect(() => {
    let ws, retry, delay = 1000, closed = false;

    const connect = () => {
      const token = localStorage.getItem('siem_token');
      if (!token) return;
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(`${protocol}//${window.location.host}/ws/alerts?token=${encodeURIComponent(token)}`);
      ws.onopen = () => { setConnected(true); delay = 1000; };
      ws.onclose = () => {
        setConnected(false);
        if (!closed) { retry = setTimeout(connect, delay); delay = Math.min(delay * 2, 15000); }
      };
      ws.onmessage = (event) => {
        let msg;
        try { msg = JSON.parse(event.data); } catch { return; }
        if (msg.type !== 'NEW_ALERTS') return;
        const entry = { ...msg, receivedAt: new Date() };
        setRecent((prev) => [entry, ...prev].slice(0, 50));
        listeners.current.forEach((fn) => fn(entry));
      };
    };

    connect();
    return () => { closed = true; clearTimeout(retry); ws?.close(); };
  }, []);

  const subscribe = useCallback((fn) => {
    listeners.current.add(fn);
    return () => listeners.current.delete(fn);
  }, []);

  return <LiveContext.Provider value={{ connected, subscribe, recent }}>{children}</LiveContext.Provider>;
}

export const useLive = () => useContext(LiveContext);

export function useLiveAlerts(handler) {
  const { subscribe } = useLive();
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => subscribe((msg) => ref.current(msg)), [subscribe]);
}
