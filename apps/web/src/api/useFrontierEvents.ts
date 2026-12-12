import { useEffect, useRef, useState } from "react";
import { ApiV2ClientError } from "./client";
import type { FrontierEventV2, ScoreJobStatusV2 } from "./schema.generated";

export type FrontierConnectionStatus =
  | "idle"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "offline";

export interface FrontierEventSourceLike {
  onopen: ((event: Event) => void) | null;
  onmessage: ((event: MessageEvent<string>) => void) | null;
  onerror: ((event: Event) => void) | null;
  addEventListener(type: string, listener: EventListener): void;
  removeEventListener(type: string, listener: EventListener): void;
  close(): void;
}

export type FrontierEventType = "hello" | "frontier" | "message";

export type FrontierStreamOpener = (signal: AbortSignal) => Promise<Response>;

export interface ParsedSseMessage {
  event: string;
  data: string;
}

export const MAX_SSE_EVENT_BYTES = 2 * 1024 * 1024;

/**
 * Incremental WHATWG Server-Sent Events parser with bounded memory usage.
 * Supports LF, CRLF, and CR line endings (including CRLF split across chunk boundaries),
 * multi-line `data:` payloads, comment keep-alives, and leading UTF-8 BOM stripping.
 */
export class SseFrameParser {
  private readonly maxEventBytes: number;
  private buffer = "";
  private eventType = "";
  private dataLines: string[] = [];
  private dataBytes = 0;
  private atStreamStart = true;

  constructor(maxEventBytes = MAX_SSE_EVENT_BYTES) {
    this.maxEventBytes = maxEventBytes;
  }

  feed(chunk: string, onMessage: (msg: ParsedSseMessage) => void): void {
    if (!chunk) {
      return;
    }
    let text = chunk;
    if (this.atStreamStart) {
      this.atStreamStart = false;
      if (text.startsWith("\uFEFF")) {
        text = text.slice(1);
      }
    }
    this.buffer += text;
    if (this.buffer.length + this.dataBytes > this.maxEventBytes) {
      throw new Error("SSE frame buffer exceeded maximum allowed size.");
    }
    this.drain(false, onMessage);
  }

  flush(onMessage: (msg: ParsedSseMessage) => void): void {
    this.drain(true, onMessage);
    // Per WHATWG SSE spec, incomplete frames without a terminating blank line are not dispatched on EOF.
    this.buffer = "";
    this.eventType = "";
    this.dataLines = [];
    this.dataBytes = 0;
  }

  private drain(isFinal: boolean, onMessage: (msg: ParsedSseMessage) => void): void {
    let lineStart = 0;
    const len = this.buffer.length;
    for (let i = 0; i < len; i += 1) {
      const ch = this.buffer.charCodeAt(i);
      if (ch === 0x0a) {
        // LF
        this.processLine(this.buffer.slice(lineStart, i), onMessage);
        lineStart = i + 1;
      } else if (ch === 0x0d) {
        // CR or CRLF
        if (i + 1 < len) {
          this.processLine(this.buffer.slice(lineStart, i), onMessage);
          if (this.buffer.charCodeAt(i + 1) === 0x0a) {
            i += 1;
          }
          lineStart = i + 1;
        } else if (isFinal) {
          this.processLine(this.buffer.slice(lineStart, i), onMessage);
          lineStart = i + 1;
        } else {
          // Hold trailing CR so a CRLF split across chunk boundaries does not dispatch early.
          break;
        }
      }
    }
    if (lineStart > 0) {
      this.buffer = this.buffer.slice(lineStart);
    }
  }

  private processLine(line: string, onMessage: (msg: ParsedSseMessage) => void): void {
    if (line === "") {
      this.dispatchIfPending(onMessage);
      return;
    }
    if (line.startsWith(":")) {
      // Comment / keep-alive heartbeat.
      return;
    }
    const colonIdx = line.indexOf(":");
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
    let value = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }

    if (field === "event") {
      this.eventType = value;
    } else if (field === "data") {
      this.dataBytes += value.length + 1;
      if (this.dataBytes > this.maxEventBytes) {
        throw new Error("SSE event payload exceeded maximum allowed size.");
      }
      this.dataLines.push(value);
    }
    // `id`, `retry`, and unknown fields are intentionally ignored; backoff is bounded locally.
  }

  private dispatchIfPending(onMessage: (msg: ParsedSseMessage) => void): void {
    if (this.dataLines.length === 0) {
      this.eventType = "";
      this.dataBytes = 0;
      return;
    }
    const event = this.eventType || "message";
    const data = this.dataLines.join("\n");
    this.eventType = "";
    this.dataLines = [];
    this.dataBytes = 0;
    onMessage({ event, data });
  }
}

export interface UseFrontierEventsOptions {
  eventsUrl: string;
  enabled?: boolean;
  onFrontier?: (event: FrontierEventV2, meta?: { eventType: FrontierEventType }) => void;
  onScoreJob?: (job: ScoreJobStatusV2) => void;
  onAuthError?: (error: ApiV2ClientError) => void;
  openStream?: FrontierStreamOpener;
  createEventSource?: (url: string) => FrontierEventSourceLike;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
}

export interface UseFrontierEventsResult {
  status: FrontierConnectionStatus;
  lastEvent: FrontierEventV2 | null;
  lastEventAt: number | null;
  reconnectAttempt: number;
}

export function useFrontierEvents({
  eventsUrl,
  enabled = true,
  onFrontier,
  onScoreJob,
  onAuthError,
  openStream,
  createEventSource,
  baseBackoffMs = 1000,
  maxBackoffMs = 15000,
}: UseFrontierEventsOptions): UseFrontierEventsResult {
  const [status, setStatus] = useState<FrontierConnectionStatus>(
    enabled ? "connecting" : "idle",
  );
  const [lastEvent, setLastEvent] = useState<FrontierEventV2 | null>(null);
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);
  const [reconnectAttempt, setReconnectAttempt] = useState(0);

  const onFrontierRef = useRef(onFrontier);
  onFrontierRef.current = onFrontier;

  const onScoreJobRef = useRef(onScoreJob);
  onScoreJobRef.current = onScoreJob;

  const onAuthErrorRef = useRef(onAuthError);
  onAuthErrorRef.current = onAuthError;

  const factoryRef = useRef(createEventSource);
  factoryRef.current = createEventSource;

  useEffect(() => {
    setLastEvent(null);
    setLastEventAt(null);
    if (!enabled) {
      setStatus("idle");
      setReconnectAttempt(0);
      return;
    }

    const useCustomEventSource = Boolean(factoryRef.current);
    const useFetchStream = !useCustomEventSource && typeof openStream === "function";

    if (!useCustomEventSource && !useFetchStream && typeof globalThis.EventSource === "undefined") {
      setStatus("offline");
      return;
    }

    let disposed = false;
    let attempt = 0;
    let detachActive: (() => void) | null = null;
    let reconnectTimer: ReturnType<typeof globalThis.setTimeout> | null = null;

    const handlePayload = (rawData: string, eventType: FrontierEventType) => {
      if (disposed || !rawData) {
        return;
      }
      try {
        const parsed = JSON.parse(rawData) as FrontierEventV2;
        if (!Array.isArray(parsed?.repositories)) {
          return;
        }
        setLastEvent(parsed);
        setLastEventAt(Date.now());
        onFrontierRef.current?.(parsed, { eventType });
      } catch {
        // Ignore malformed or heartbeat comments safely.
      }
    };

    const handleScoreJobPayload = (rawData: string) => {
      if (disposed || !rawData) {
        return;
      }
      try {
        const parsed = JSON.parse(rawData) as ScoreJobStatusV2;
        if (typeof parsed?.job_id === "string" && typeof parsed?.state === "string") {
          onScoreJobRef.current?.(parsed);
        }
      } catch {
        // Ignore malformed score_job frames safely.
      }
    };

    const scheduleReconnect = (reconnectFn: () => void) => {
      if (disposed) {
        return;
      }
      if (reconnectTimer !== null) {
        globalThis.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      attempt += 1;
      setReconnectAttempt(attempt);
      setStatus("reconnecting");
      const exponent = Math.min(30, attempt - 1);
      const delayMs = Math.min(maxBackoffMs, baseBackoffMs * 2 ** exponent);
      reconnectTimer = globalThis.setTimeout(reconnectFn, delayMs);
    };

    if (useFetchStream && openStream) {
      let activeConn: object | null = null;

      const connectFetchStream = async () => {
        if (disposed) {
          return;
        }
        const conn = {};
        activeConn = conn;
        setStatus(attempt === 0 ? "connecting" : "reconnecting");

        const abortController = new AbortController();
        let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
        let connClosed = false;

        const detachConn = () => {
          if (connClosed) {
            return;
          }
          connClosed = true;
          abortController.abort();
          if (reader) {
            const activeReader = reader;
            reader = null;
            void activeReader.cancel().catch(() => {});
          }
        };
        detachActive = detachConn;

        const isCurrent = () => !disposed && !connClosed && activeConn === conn;

        try {
          const response = await openStream(abortController.signal);
          if (!isCurrent()) {
            void response.body?.cancel().catch(() => {});
            return;
          }
          if (!response.body) {
            throw new ApiV2ClientError(
              502,
              "invalid_response",
              "Event stream response body is unavailable.",
            );
          }

          reader = response.body.getReader();
          attempt = 0;
          setReconnectAttempt(0);
          setStatus("connected");

          const decoder = new TextDecoder("utf-8");
          const parser = new SseFrameParser();

          const dispatchParsed = (msg: ParsedSseMessage) => {
            if (!isCurrent()) {
              return;
            }
            if (msg.event === "hello") {
              handlePayload(msg.data, "hello");
            } else if (msg.event === "frontier") {
              handlePayload(msg.data, "frontier");
            } else if (msg.event === "score_job") {
              handleScoreJobPayload(msg.data);
            } else if (msg.event === "message") {
              handlePayload(msg.data, "message");
            }
          };

          while (isCurrent()) {
            const { value, done } = await reader.read();
            if (!isCurrent()) {
              break;
            }
            if (done) {
              const tail = decoder.decode();
              if (tail) {
                parser.feed(tail, dispatchParsed);
              }
              parser.flush(dispatchParsed);
              break;
            }
            if (value && value.byteLength > 0) {
              const text = decoder.decode(value, { stream: true });
              parser.feed(text, dispatchParsed);
            }
          }

          if (!isCurrent()) {
            return;
          }
          detachConn();
          activeConn = null;
          scheduleReconnect(() => {
            void connectFetchStream();
          });
        } catch (err) {
          if (!isCurrent() || abortController.signal.aborted) {
            detachConn();
            return;
          }
          detachConn();
          activeConn = null;

          if (err instanceof ApiV2ClientError && (err.status === 401 || err.status === 403)) {
            setStatus("offline");
            onAuthErrorRef.current?.(err);
            return;
          }

          scheduleReconnect(() => {
            void connectFetchStream();
          });
        }
      };

      void connectFetchStream();

      return () => {
        disposed = true;
        activeConn = null;
        if (reconnectTimer !== null) {
          globalThis.clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
        if (detachActive) {
          detachActive();
          detachActive = null;
        }
      };
    }

    let activeSource: FrontierEventSourceLike | null = null;

    const connectEventSource = () => {
      if (disposed) {
        return;
      }
      setStatus(attempt === 0 ? "connecting" : "reconnecting");
      const source = factoryRef.current
        ? factoryRef.current(eventsUrl)
        : (new globalThis.EventSource(eventsUrl) as unknown as FrontierEventSourceLike);
      activeSource = source;

      const onNamedHello: EventListener = (evt) => {
        if (disposed || activeSource !== source) {
          return;
        }
        const messageEvent = evt as MessageEvent<string>;
        if (typeof messageEvent.data === "string") {
          handlePayload(messageEvent.data, "hello");
        }
      };

      const onNamedFrontier: EventListener = (evt) => {
        if (disposed || activeSource !== source) {
          return;
        }
        const messageEvent = evt as MessageEvent<string>;
        if (typeof messageEvent.data === "string") {
          handlePayload(messageEvent.data, "frontier");
        }
      };

      const onNamedScoreJob: EventListener = (evt) => {
        if (disposed || activeSource !== source) {
          return;
        }
        const messageEvent = evt as MessageEvent<string>;
        if (typeof messageEvent.data !== "string" || !messageEvent.data) {
          return;
        }
        handleScoreJobPayload(messageEvent.data);
      };

      let cleaned = false;
      const detachSource = (target: FrontierEventSourceLike) => {
        if (cleaned) {
          return;
        }
        cleaned = true;
        target.removeEventListener("hello", onNamedHello);
        target.removeEventListener("frontier", onNamedFrontier);
        target.removeEventListener("score_job", onNamedScoreJob);
        target.onopen = null;
        target.onmessage = null;
        target.onerror = null;
        target.close();
      };

      source.addEventListener("hello", onNamedHello);
      source.addEventListener("frontier", onNamedFrontier);
      source.addEventListener("score_job", onNamedScoreJob);

      source.onopen = () => {
        if (disposed || activeSource !== source) {
          return;
        }
        attempt = 0;
        setReconnectAttempt(0);
        setStatus("connected");
      };

      source.onmessage = (evt) => {
        if (disposed || activeSource !== source) {
          return;
        }
        if (typeof evt.data === "string") {
          handlePayload(evt.data, "message");
        }
      };

      source.onerror = () => {
        if (disposed || activeSource !== source) {
          return;
        }
        detachSource(source);
        activeSource = null;
        scheduleReconnect(connectEventSource);
      };

      detachActive = () => detachSource(source);
    };

    connectEventSource();

    return () => {
      disposed = true;
      if (reconnectTimer !== null) {
        globalThis.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (detachActive) {
        detachActive();
        detachActive = null;
      }
      activeSource = null;
    };
  }, [eventsUrl, enabled, baseBackoffMs, maxBackoffMs, openStream]);

  return { status, lastEvent, lastEventAt, reconnectAttempt };
}
