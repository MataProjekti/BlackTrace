import { useEffect, useRef, useState } from "react";
import { apiClient, API_BASE_URL } from "@/lib/api/client";
import type { RealtimeEvent } from "@/types/api";

export type RealtimeStatus = "connecting" | "live" | "offline";

/**
 * Tenant-scoped realtime channel. The client requests a single-use ticket over
 * authenticated HTTP, then opens the WebSocket with that ticket. Reconnects use
 * exponential backoff (1s..30s) and always fetch a fresh ticket.
 */
export function useRealtime(onEvent: (event: RealtimeEvent) => void): { status: RealtimeStatus; lastEventAt: number | null } {
  const [status, setStatus] = useState<RealtimeStatus>("connecting");
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;

  useEffect(() => {
    let disposed = false;
    let socket: WebSocket | null = null;
    let timer: number | null = null;
    let backoff = 1000;

    const base = API_BASE_URL.replace(/^http/, "ws").replace(/\/$/, "");

    const connect = async () => {
      if (disposed) return;
      setStatus("connecting");
      try {
        const { data } = await apiClient.post<{ ticket: string }>("/ws/ticket");
        if (disposed) return;
        const ws = new WebSocket(`${base}/ws?ticket=${encodeURIComponent(data.ticket)}`);
        socket = ws;

        ws.onopen = () => {
          backoff = 1000;
          setStatus("live");
        };
        ws.onmessage = (message) => {
          try {
            const parsed = JSON.parse(String(message.data)) as RealtimeEvent;
            if (parsed.type === "heartbeat" || parsed.type === "connected") return;
            setLastEventAt(Date.now());
            handlerRef.current(parsed);
          } catch {
            // Ignore malformed frames; the connection stays alive.
          }
        };
        ws.onclose = () => {
          if (disposed) return;
          socket = null;
          setStatus("offline");
          timer = window.setTimeout(() => {
            backoff = Math.min(backoff * 2, 30_000);
            void connect();
          }, backoff);
        };
        ws.onerror = () => {
          ws.close();
        };
      } catch {
        if (disposed) return;
        setStatus("offline");
        timer = window.setTimeout(() => {
          backoff = Math.min(backoff * 2, 30_000);
          void connect();
        }, backoff);
      }
    };

    void connect();

    return () => {
      disposed = true;
      if (timer !== null) window.clearTimeout(timer);
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
    };
  }, []);

  return { status, lastEventAt };
}
