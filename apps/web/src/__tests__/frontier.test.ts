import { act, renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ApiV2ClientError } from "../api/client";
import { SseFrameParser, useFrontierEvents } from "../api/useFrontierEvents";
import { ControlledEventSource } from "./fixtures";
import type { ParsedSseMessage } from "../api/useFrontierEvents";

describe("useFrontierEvents", () => {
  it("subscribes to frontier SSE events, backs off on errors, and closes on unmount", () => {
    vi.useFakeTimers();
    const sources: ControlledEventSource[] = [];
    const onFrontier = vi.fn();

    const { result, unmount } = renderHook(() =>
      useFrontierEvents({
        eventsUrl: "/api/v2/events",
        enabled: true,
        onFrontier,
        baseBackoffMs: 500,
        maxBackoffMs: 4000,
        createEventSource: (url) => {
          const src = new ControlledEventSource(url);
          sources.push(src);
          return src;
        },
      }),
    );

    expect(sources).toHaveLength(1);
    expect(result.current.status).toBe("connecting");

    act(() => {
      sources[0]?.emitOpen();
    });
    expect(result.current.status).toBe("connected");

    act(() => {
      sources[0]?.emitFrontier({
        api_version: "2.0",
        observed_at: "2026-12-07T15:00:00Z",
        repositories: [
          {
            repository_id: "0123456789abcdef01234567",
            available: true,
            event_count: 5,
            frontier_sha256: "a".repeat(64),
            size_bytes: 512,
          },
        ],
      });
    });
    expect(onFrontier).toHaveBeenCalledTimes(1);
    expect(result.current.lastEvent?.repositories[0]?.event_count).toBe(5);

    act(() => {
      sources[0]?.emitError();
    });
    expect(sources[0]?.close).toHaveBeenCalled();
    expect(result.current.status).toBe("reconnecting");
    expect(result.current.reconnectAttempt).toBe(1);

    act(() => {
      vi.advanceTimersByTime(500);
    });
    expect(sources).toHaveLength(2);

    act(() => {
      sources[1]?.emitOpen();
    });
    expect(result.current.status).toBe("connected");
    expect(result.current.reconnectAttempt).toBe(0);

    unmount();
    expect(sources[1]?.close).toHaveBeenCalled();
    expect(sources[1]?.onopen).toBeNull();
    vi.useRealTimers();
  });

  it("parses chunk-split CRLF, UTF-8 BOM, multi-line data, comments, and enforces size caps", () => {
    const parser = new SseFrameParser(512);
    const received: ParsedSseMessage[] = [];

    parser.feed("\uFEFF: keep-alive\r\nevent: hello\rdata: {\"a\":1}\r", (m) => received.push(m));
    expect(received).toHaveLength(0);
    parser.feed("\n\r\nevent: frontier\ndata: line1\ndata:line2\n\n", (m) => received.push(m));
    expect(received).toEqual([
      { event: "hello", data: "{\"a\":1}" },
      { event: "frontier", data: "line1\nline2" },
    ]);

    const bounded = new SseFrameParser(32);
    expect(() => bounded.feed(`data: ${"x".repeat(64)}`, () => {})).toThrow(/maximum allowed size/i);
  });

  it("streams authenticated fetch SSE events, reconnects on EOF/503, aborts on unmount, and stops on 401/403", async () => {
    vi.useFakeTimers();
    const encoder = new TextEncoder();
    const controllers: ReadableStreamDefaultController<Uint8Array>[] = [];
    const signals: AbortSignal[] = [];

    const onFrontier = vi.fn();
    const onAuthError = vi.fn();

    let callIndex = 0;
    const openStream = vi.fn(async (signal: AbortSignal) => {
      signals.push(signal);
      callIndex += 1;
      if (callIndex === 2) {
        throw new ApiV2ClientError(503, "http_503", "Busy");
      }
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controllers.push(controller);
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    });

    const { result, unmount, rerender } = renderHook(
      ({ opener }) =>
        useFrontierEvents({
          eventsUrl: "/api/v2/events",
          enabled: true,
          openStream: opener,
          onFrontier,
          onAuthError,
          baseBackoffMs: 250,
          maxBackoffMs: 2000,
        }),
      { initialProps: { opener: openStream } },
    );

    await act(async () => {
      await Promise.resolve();
    });
    expect(openStream).toHaveBeenCalledTimes(1);
    expect(result.current.status).toBe("connected");

    await act(async () => {
      controllers[0]?.enqueue(
        encoder.encode(
          `: keep-alive\n\nevent: hello\ndata: ${JSON.stringify({
            api_version: "2.0",
            observed_at: "2026-12-12T00:00:00Z",
            repositories: [
              {
                repository_id: "0123456789abcdef01234567",
                available: true,
                event_count: 1,
                frontier_sha256: "b".repeat(64),
                size_bytes: 128,
              },
            ],
          })}\n\n`,
        ),
      );
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(onFrontier).toHaveBeenCalledTimes(1);
    expect(onFrontier.mock.calls[0]?.[1]).toEqual({ eventType: "hello" });

    // Clean server EOF triggers backoff reconnect.
    await act(async () => {
      controllers[0]?.close();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(result.current.status).toBe("reconnecting");
    expect(result.current.reconnectAttempt).toBe(1);

    // Advance 250ms -> call 2 throws 503 -> backs off to 500ms.
    await act(async () => {
      vi.advanceTimersByTime(250);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(openStream).toHaveBeenCalledTimes(2);
    expect(result.current.reconnectAttempt).toBe(2);

    // Advance 500ms -> call 3 connects cleanly.
    await act(async () => {
      vi.advanceTimersByTime(500);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(openStream).toHaveBeenCalledTimes(3);
    expect(result.current.status).toBe("connected");
    expect(result.current.reconnectAttempt).toBe(0);

    // Replacing openStream (e.g. token update) aborts the prior signal and stops on 401 without reconnect spam.
    const unauthorizedOpener = vi.fn(async (signal: AbortSignal) => {
      signals.push(signal);
      throw new ApiV2ClientError(401, "unauthorized", "Invalid bearer authentication token.");
    });
    rerender({ opener: unauthorizedOpener });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(signals[2]?.aborted).toBe(true);
    expect(unauthorizedOpener).toHaveBeenCalledTimes(1);
    expect(result.current.status).toBe("offline");
    expect(onAuthError).toHaveBeenCalledTimes(1);
    expect(onAuthError.mock.calls[0]?.[0]).toMatchObject({ status: 401, code: "unauthorized" });

    // Advancing timers must NOT trigger reconnects after 401/403 auth refusal.
    await act(async () => {
      vi.advanceTimersByTime(10_000);
      await Promise.resolve();
    });
    expect(unauthorizedOpener).toHaveBeenCalledTimes(1);

    unmount();
    vi.useRealTimers();
  });
});
