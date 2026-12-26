import { describe, expect, it, vi } from 'vitest';
import {
  CIRCUIT_BREAKER_STATUSES,
  appendRollingBuffer,
  buildReconnectUrl,
  computeBackoffDelayMs,
  createDefaultStreamScheduler,
  createInitialSessionState,
  createSSEParser,
  createStreamClient,
  extractHeaderCaseInsensitive,
  isCircuitBreakerStatus,
  sessionReducer,
  sliceUtf8Tail,
  utf8ByteLength,
  type StreamConnectRequest,
  type StreamScheduler,
} from './streamClient.js';
import type { UsageUpdatePayload, WireEventEnvelope } from './events.js';

function makeUsage(used: number, limit = 1000): UsageUpdatePayload {
  return {
    used,
    limit,
    headroom_tokens: Math.max(0, limit - used),
    cache_read_tokens: 100,
    cache_write_tokens: 20,
    cache_hit_ratio: 0.25,
    cache_known: true,
    cost_usd: 0.05,
    cost_known: true,
    estimated: false,
    context_breakdown: {
      system_prompt_tokens: used,
      tools_schema_tokens: 0,
      history_tokens: 0,
      tool_outputs_tokens: 0,
      active_turn_tokens: 0,
    },
  };
}

function createManualScheduler() {
  const frames: Array<{ cb: () => void; cancelled: boolean }> = [];
  const timers: Array<{ cb: () => void; delayMs: number; cancelled: boolean }> = [];

  const scheduler: StreamScheduler = {
    scheduleFrame(cb) {
      const entry = { cb, cancelled: false };
      frames.push(entry);
      return {
        cancel() {
          entry.cancelled = true;
        },
      };
    },
    setTimeout(cb, delayMs) {
      const entry = { cb, delayMs, cancelled: false };
      timers.push(entry);
      return {
        cancel() {
          entry.cancelled = true;
        },
      };
    },
  };

  return {
    scheduler,
    frames,
    timers,
    flushFrames() {
      const pending = frames.splice(0, frames.length);
      for (const item of pending) {
        if (!item.cancelled) {
          item.cb();
        }
      }
    },
    flushNextTimer() {
      const next = timers.find((t) => !t.cancelled);
      if (next) {
        next.cancelled = true;
        next.cb();
      }
    },
  };
}

describe('streamClient: UTF-8 64 KiB rolling preview, SSE parser, backoff, and URL helpers', () => {
  it('computes UTF-8 byte lengths (1/2/3/4-byte code points) and caps rolling preview at 64 KiB', () => {
    expect(utf8ByteLength('abc')).toBe(3); // 1-byte ASCII
    expect(utf8ByteLength('\u00e9')).toBe(2); // 2-byte Latin
    expect(utf8ByteLength('\u4e2d')).toBe(3); // 3-byte CJK
    expect(utf8ByteLength('\u{1D11E}')).toBe(4); // 4-byte surrogate pair (musical symbol)

    expect(sliceUtf8Tail('hello', 10)).toBe('hello');
    expect(sliceUtf8Tail('ab\u00e9\u4e2d\u{1D11E}', 7)).toBe('\u4e2d\u{1D11E}');
    expect(sliceUtf8Tail('ab\u00e9\u4e2d', 5)).toBe('\u00e9\u4e2d');

    // 128 KiB streaming input must cap preview at <= 64 KiB while retaining full authoritative text.
    const empty = {
      full: '',
      preview: '',
      totalBytes: 0,
      previewBytes: 0,
      previewTruncated: false,
    };
    expect(appendRollingBuffer(empty, '')).toBe(empty);

    const chunk64k = 'x'.repeat(65536);
    const afterFirst = appendRollingBuffer(empty, chunk64k);
    expect(afterFirst.previewTruncated).toBe(false);
    expect(afterFirst.previewBytes).toBe(65536);

    const afterSecond = appendRollingBuffer(afterFirst, chunk64k);
    expect(afterSecond.totalBytes).toBe(131072);
    expect(afterSecond.previewBytes).toBe(65536);
    expect(afterSecond.previewTruncated).toBe(true);
    expect(afterSecond.full.length).toBe(131072);
  });

  it('parses incremental SSE chunks with comments, multi-line data, CRLF, and reset', () => {
    const frames: Array<{ id?: string; event: string; data: string }> = [];
    const parser = createSSEParser((f) => frames.push(f));

    parser.push(': keepalive\r\n\r\n');
    parser.push('id: 7\r\nevent: content.delta\r\ndata: {"delta":\r\ndata: "hi"}\r\n');
    parser.push('ignored-no-colon\r\n\r\n');
    parser.push('event: notice\ndata: {"level":"info","message":"ok"}\n\n');

    expect(frames).toEqual([
      { id: '7', event: 'content.delta', data: '{"delta":\n"hi"}' },
      { id: undefined, event: 'notice', data: '{"level":"info","message":"ok"}' },
    ]);

    parser.push('data: partial');
    parser.reset();
    parser.push('\n');
    expect(frames).toHaveLength(2);
  });

  it('computes exponential backoff with jitter, reconnect URLs, and header lookup', () => {
    expect(CIRCUIT_BREAKER_STATUSES).toEqual([401, 403, 404]);
    expect(isCircuitBreakerStatus(401)).toBe(true);
    expect(isCircuitBreakerStatus(500)).toBe(false);

    expect(computeBackoffDelayMs(0, { random: () => 0.5 })).toBe(500);
    expect(computeBackoffDelayMs(1, { random: () => 0.5 })).toBe(1000);
    expect(computeBackoffDelayMs(10, { random: () => 0.5 })).toBe(15000);
    expect(computeBackoffDelayMs(0, { random: () => 0 })).toBe(375);
    expect(computeBackoffDelayMs(0, { random: () => 1 })).toBe(625);
    // Default random works without throwing.
    expect(computeBackoffDelayMs(0)).toBeGreaterThanOrEqual(0);

    expect(buildReconnectUrl('/v1/stream', 0)).toBe('/v1/stream');
    expect(buildReconnectUrl('/v1/stream', 42)).toBe('/v1/stream?after_seq=42');
    expect(buildReconnectUrl('/v1/stream?foo=1&after_seq=10#top', 42)).toBe(
      '/v1/stream?foo=1&after_seq=42#top',
    );

    expect(extractHeaderCaseInsensitive(undefined, 'x-app-version')).toBeNull();
    expect(
      extractHeaderCaseInsensitive({ 'Content-Type': 'text/plain' }, 'x-app-version'),
    ).toBeNull();
    expect(
      extractHeaderCaseInsensitive({ 'X-App-Version': ' v2.1.0 ' }, 'x-app-version'),
    ).toBe('v2.1.0');
    expect(
      extractHeaderCaseInsensitive({ 'X-App-Version': '   ' }, 'x-app-version'),
    ).toBeNull();
  });
});

describe('streamClient: all 17 canonical events, dedup, coalescing, custom passthrough, and snapshots', () => {
  it('replays all 17 canonical events + custom.<ns>.<name>, coalesces 3 delta types, deduplicates, and rejects unknown events', () => {
    const manual = createManualScheduler();
    const customEvents: WireEventEnvelope[] = [];
    const warnings: Array<{ reason: string; raw: unknown }> = [];

    const client = createStreamClient({
      url: '/v1/sessions/s1/stream',
      scheduler: manual.scheduler,
      onCustomEvent: (ev) => customEvents.push(ev),
      onProtocolWarning: (w) => warnings.push(w),
    });

    // 1. snapshot (initial)
    expect(
      client.ingest({
        seq: 1,
        type: 'snapshot',
        run_id: 'r0',
        payload: {
          reason: 'initial',
          session_id: 's1',
          last_seq: 1,
          title: 'Initial',
          tasks: [{ id: 't0', title: 'Init', status: 'completed' }],
          subagents: [{ subagent_id: 'sa0', isolation: 'lightweight', status: 'done' }],
          artifacts: [{ id: 'a0', kind: 'file', title: 'readme.md' }],
          active_capabilities: ['fs'],
          usage: makeUsage(100),
        },
      }),
    ).toBe(true);

    // 2. run.start
    client.ingest({
      seq: 2,
      type: 'run.start',
      run_id: 'r1',
      payload: {
        session_id: 's1',
        title: 'Run One',
        workspace_dir: '/repo',
        run_id: 'r1',
        model: 'gpt-5',
        effort: 'high',
        ultra_concurrent: true,
        permission_mode: 'workspace-write',
      },
    });

    // 3. think.delta (multiple coalesced in one frame + duplicate dropped)
    client.ingest({ seq: 3, type: 'think.delta', run_id: 'r1', payload: { delta: 'Plan ' } });
    client.ingest({ seq: 3, type: 'think.delta', run_id: 'r1', payload: { delta: 'DUP ' } });
    client.ingest({ seq: 4, type: 'think.delta', run_id: 'r1', payload: { delta: 'step 1' } });
    expect(client.getSnapshot().session.activeRun?.thinking.full).toBe(''); // coalesced until frame flush

    // 4. content.delta (multiple coalesced in same frame)
    client.ingest({ seq: 5, type: 'content.delta', run_id: 'r1', payload: { delta: 'Hello ' } });
    client.ingest({ seq: 6, type: 'content.delta', run_id: 'r1', payload: { delta: 'world!' } });

    // 5. tool.output.delta (coalesced same tool+stream, then eof / artifact_ref split)
    client.ingest({
      seq: 7,
      type: 'tool.output.delta',
      run_id: 'r1',
      payload: { tool_call_id: 'tc1', stream: 'stdout', chunk: 'line1\n', chunk_index: 0, eof: false },
    });
    client.ingest({
      seq: 8,
      type: 'tool.output.delta',
      run_id: 'r1',
      payload: { tool_call_id: 'tc1', stream: 'stdout', chunk: 'line2\n', chunk_index: 1, eof: true },
    });
    client.ingest({
      seq: 9,
      type: 'tool.output.delta',
      run_id: 'r1',
      payload: {
        tool_call_id: 'tc1',
        stream: 'stdout',
        chunk_index: 2,
        eof: true,
        artifact_ref: {
          url: 'https://example.com/out.bin',
          sha256: 'abc',
          size_bytes: 99999,
          mime_type: 'application/octet-stream',
        },
      },
    });

    manual.flushFrames();
    const afterDeltas = client.getSnapshot();
    expect(afterDeltas.coalescedBatchCount).toBe(1);
    expect(afterDeltas.coalescedDeltaCount).toBe(7);
    expect(afterDeltas.session.droppedDuplicates).toBe(1);
    expect(afterDeltas.session.activeRun?.thinking.full).toBe('Plan step 1');
    expect(afterDeltas.session.activeRun?.content.full).toBe('Hello world!');
    expect(afterDeltas.session.activeRun?.thinkingCollapsed).toBe(true);
    expect(afterDeltas.session.toolOutputs['tc1']?.output.full).toBe('line1\nline2\n');
    expect(afterDeltas.session.toolOutputs['tc1']?.artifactRef?.size_bytes).toBe(99999);

    // Duplicate delta after commit (both exact seq and lower out-of-order seq) is rejected.
    client.ingest({ seq: 6, type: 'content.delta', run_id: 'r1', payload: { delta: 'DUP' } });
    client.ingest({ seq: 1, type: 'content.delta', run_id: 'r1', payload: { delta: 'OLD' } });
    expect(client.getSnapshot().session.droppedDuplicates).toBe(3);

    // Tool output delta coalescing when chunk is omitted on adjacent frames.
    client.ingest({
      seq: 28,
      type: 'tool.output.delta',
      run_id: 'r-tool',
      payload: { tool_call_id: 'tc-empty', stream: 'stdout', chunk_index: 0, eof: false },
    });
    client.ingest({
      seq: 29,
      type: 'tool.output.delta',
      run_id: 'r-tool',
      payload: { tool_call_id: 'tc-empty', stream: 'stdout', chunk_index: 1, eof: false },
    });
    manual.flushFrames();
    expect(client.getSnapshot().session.toolOutputs['tc-empty']?.output.full).toBe('');

    // Queue another delta, then emit control event -> pending delta auto-flushes before control event.
    client.ingest({ seq: 10, type: 'content.delta', run_id: 'r1', payload: { delta: ' More' } });

    // 6. step.update (with unsafe source filtering, capability delta, artifacts update, tree & session meta)
    client.ingest({
      seq: 11,
      type: 'step.update',
      run_id: 'r1',
      payload: {
        step_id: 'st1',
        tool_name: 'search',
        status: 'done',
        sources: [
          { title: 'Good', url: 'https://example.com/doc' },
          { title: 'BadJS', url: 'javascript:alert(1)' },
          { title: 'BadFile', url: 'file:///etc/passwd' },
        ],
        capability_changed: { activated: ['git'], deactivated: ['fs'] },
        artifacts_update: {
          added: [{ id: 'a1', kind: 'command', title: 'test' }],
          updated: [{ id: 'a0', kind: 'file', title: 'updated.md' }],
          removed: ['a0'],
        },
        tree_update: { head_entry_id: 'node-2' },
        session_meta_update: { title: 'Meta Title', pinned: true, archived: false, visibility: 'public' },
      },
    });
    expect(client.getSnapshot().session.activeRun?.content.full).toBe('Hello world! More');
    expect(client.getSnapshot().session.steps['st1']?.sources).toEqual([
      { title: 'Good', url: 'https://example.com/doc' },
    ]);
    expect(client.getSnapshot().session.activeCapabilities).toEqual(['git']);
    expect(client.getSnapshot().session.artifacts['a0']).toBeUndefined();
    expect(client.getSnapshot().session.artifacts['a1']?.title).toBe('test');
    expect(client.getSnapshot().session.headEntryId).toBe('node-2');
    expect(client.getSnapshot().session.title).toBe('Meta Title');
    expect(client.getSnapshot().session.pinned).toBe(true);

    // Step update with explicit capability active list and fallback key.
    client.ingest({
      seq: 12,
      type: 'step.update',
      run_id: 'r1',
      payload: {
        capability_changed: { active: ['web', 'git'] },
      },
    });
    expect(client.getSnapshot().session.activeCapabilities).toEqual(['web', 'git']);

    // 7. subagent.update
    client.ingest({
      seq: 13,
      type: 'subagent.update',
      run_id: 'r1',
      payload: {
        subagent_id: 'sa1',
        parent_agent_id: 'sa0',
        isolation: 'isolated',
        isolation_backend: 'sandbox',
        status: 'running',
      },
    });

    // 8. task.sync
    client.ingest({
      seq: 14,
      type: 'task.sync',
      run_id: 'r1',
      payload: { tasks: [{ id: 't1', title: 'Verify', status: 'in_progress' }] },
    });

    // 9. artifact.upsert
    client.ingest({
      seq: 15,
      type: 'artifact.upsert',
      run_id: 'r1',
      payload: { id: 'a2', kind: 'link', url: 'https://example.com' },
    });

    // 10. usage.update
    client.ingest({
      seq: 16,
      type: 'usage.update',
      run_id: 'r1',
      payload: makeUsage(860, 1000),
    });
    expect(client.getSnapshot().session.usageSummary?.isWarning).toBe(true);

    // 11. compaction.notice (start + done)
    client.ingest({
      seq: 17,
      type: 'compaction.notice',
      run_id: 'r1',
      payload: { phase: 'start' },
    });
    client.ingest({
      seq: 18,
      type: 'compaction.notice',
      run_id: 'r1',
      payload: { phase: 'done', tokens_saved: 400 },
    });
    expect(client.getSnapshot().session.compaction.count).toBe(1);
    expect(client.getSnapshot().session.compaction.lastSavedTokens).toBe(400);

    // 12. notice
    client.ingest({
      seq: 19,
      type: 'notice',
      run_id: 'r1',
      payload: { level: 'warning', message: 'memory fallback active' },
    });

    // 13. ask_user.request
    client.ingest({
      seq: 20,
      type: 'ask_user.request',
      run_id: 'r1',
      payload: {
        request_id: 'ask-1',
        questions: [{ id: 'q1', prompt: 'Pick one', options: [{ id: 'o1', label: 'A' }] }],
      },
    });

    // 14. approval.request
    client.ingest({
      seq: 21,
      type: 'approval.request',
      run_id: 'r1',
      payload: { request_id: 'app-1', tool_name: 'rm', risk_level: 'high' },
    });

    // 15. steer.event
    client.ingest({
      seq: 22,
      type: 'steer.event',
      run_id: 'r1',
      payload: { phase: 'injected', summary: 'Focus on tests' },
    });

    // Custom extension event passthrough + duplicate suppression.
    client.ingest({
      seq: 23,
      type: 'custom.host.audit_mark',
      run_id: 'r1',
      payload: { reviewer: 'alice' },
    });
    client.ingest({
      seq: 23,
      type: 'custom.host.audit_mark',
      run_id: 'r1',
      payload: { reviewer: 'dup' },
    });
    expect(customEvents).toHaveLength(1);
    expect(customEvents[0]?.type).toBe('custom.host.audit_mark');

    // Unknown/invalid event strictly rejected.
    expect(
      client.ingest({ seq: 24, type: 'unknown.bogus', run_id: 'r1', payload: {} }),
    ).toBe(false);
    expect(warnings).toHaveLength(1);
    expect(client.getSnapshot().rejectedEventCount).toBe(1);

    // 16. run.done
    client.ingest({
      seq: 25,
      type: 'run.done',
      run_id: 'r1',
      payload: {
        run_id: 'r1',
        session_id: 's1',
        stop_reason: 'end_turn',
        leaf_entry_id: 'node-3',
      },
    });
    expect(client.getSnapshot().session.status).toBe('done');
    expect(client.getSnapshot().session.activeSteers).toEqual([]);

    // 17. run.error (on new run r2, preserves partial content)
    client.ingest({ seq: 26, type: 'content.delta', run_id: 'r2', payload: { delta: 'Partial' } });
    client.ingest({
      seq: 27,
      type: 'run.error',
      run_id: 'r2',
      payload: {
        code: 'UPSTREAM_TIMEOUT',
        message: 'timed out',
        partial_saved: true,
        resumable: true,
      },
    });
    expect(client.getSnapshot().session.status).toBe('error');
    expect(client.getSnapshot().session.activeRun?.content.full).toBe('Partial');
    expect(client.getSnapshot().session.activeRun?.error?.resumable).toBe(true);

    // ring_overflow and bridge_resync snapshots perform full state resets cleanly.
    client.ingest({
      seq: 100,
      type: 'snapshot',
      run_id: 'r3',
      payload: { reason: 'ring_overflow', session_id: 's1', last_seq: 100 },
    });
    expect(client.getSnapshot().session.lastSnapshotReason).toBe('ring_overflow');
    expect(client.getSnapshot().session.lastSeq).toBe(100);
    expect(client.getSnapshot().session.activeRun).toBeNull();

    client.ingest({
      seq: 0,
      type: 'snapshot',
      run_id: 'r4',
      payload: { reason: 'bridge_resync', session_id: 's1', last_seq: 0 },
    });
    expect(client.getSnapshot().session.lastSnapshotReason).toBe('bridge_resync');
    expect(client.getSnapshot().session.snapshotResetCount).toBe(3);

    // seq=0 events bypass monotonic dedup cleanly.
    client.ingest({ seq: 0, type: 'think.delta', run_id: 'r4', payload: { delta: 'zero-seq' } });
    client.flushPendingDeltas();
    client.flushPendingDeltas(); // no-op when empty
    expect(client.getSnapshot().session.activeRun?.thinking.full).toBe('zero-seq');

    // Direct reducer check for seq=0 control event, run.done without usage, and duplicate detection.
    let s = createInitialSessionState('s0');
    s = sessionReducer(s, {
      seq: 0,
      type: 'notice',
      run_id: 'r0',
      payload: { level: 'info', message: 'hi' },
    });
    const doneNoUsage = sessionReducer(s, {
      seq: 3,
      type: 'run.done',
      run_id: 'r0',
      payload: { run_id: 'r0', session_id: 's0', stop_reason: 'done' },
    });
    expect(doneNoUsage.usageSummary).toBeNull();
    s = sessionReducer(doneNoUsage, {
      seq: 5,
      type: 'run.done',
      run_id: 'r0',
      payload: { run_id: '', session_id: 's0', stop_reason: 'done', usage: makeUsage(10) },
    });
    // Out-of-order lower seq is treated as duplicate via lastSeqByRun.
    const dupState = sessionReducer(s, {
      seq: 4,
      type: 'notice',
      run_id: 'r0',
      payload: { level: 'info', message: 'old' },
    });
    expect(dupState.droppedDuplicates).toBe(1);

    // Pure reducer coverage for step.update defaults and tool_call_id key fallback.
    const st = sessionReducer(createInitialSessionState('s0'), {
      seq: 1,
      type: 'step.update',
      run_id: 'r1',
      payload: {
        tool_call_id: 'tc-key',
        capability_changed: {},
        artifacts_update: {},
      },
    });
    expect(st.steps['tc-key']).toBeDefined();

    // Pure reducer coverage for run.start falling back to event.run_id and existing metadata.
    const rs = sessionReducer(createInitialSessionState('existing'), {
      seq: 1,
      type: 'run.start',
      run_id: 'ev-run',
      payload: {
        session_id: '',
        title: '',
        workspace_dir: '',
        run_id: '',
        model: 'm1',
      },
    });
    expect(rs.sessionId).toBe('existing');
    expect(rs.activeRun?.runId).toBe('ev-run');

    // Pure reducer coverage for tool.output.delta with empty chunk.
    const to = sessionReducer(createInitialSessionState('s0'), {
      seq: 1,
      type: 'tool.output.delta',
      run_id: 'r1',
      payload: { tool_call_id: 'tc2', stream: 'stderr', chunk_index: 0, eof: true },
    });
    expect(to.toolOutputs['tc2']?.output.full).toBe('');
  });
});

describe('streamClient: SSE/WS transport, reconnect backoff, 401/403/404 circuit breaker, and X-App-Version', () => {
  it('reconnects with ?after_seq= and Last-Event-ID, parses SSE & WS frames, detects X-App-Version, and handles offline/online', () => {
    const manual = createManualScheduler();
    let now = 1000;
    const requests: StreamConnectRequest[] = [];
    const closedCount = vi.fn();
    const versionChanges: Array<{ previous: string; current: string }> = [];
    const warnings: Array<{ reason: string; raw: unknown }> = [];

    const client = createStreamClient({
      url: '/v1/sessions/s1/stream',
      transport: 'sse',
      scheduler: manual.scheduler,
      now: () => now,
      backoff: { random: () => 0.5 },
      onAppVersionChange: (info) => versionChanges.push(info),
      onProtocolWarning: (w) => warnings.push(w),
      connect: (req) => {
        requests.push(req);
        return { close: closedCount };
      },
    });

    const sub = vi.fn();
    const unsub = client.subscribe(sub);

    client.connect();
    expect(requests).toHaveLength(1);
    expect(requests[0]?.url).toBe('/v1/sessions/s1/stream');
    expect(requests[0]?.headers).toEqual({});

    // Open with X-App-Version v1.0.0 and stream raw SSE chunks (both raw payload and full envelope).
    requests[0]!.onOpen({ headers: { 'X-App-Version': 'v1.0.0' } });
    expect(client.getSnapshot().connectionStatus).toBe('connected');
    expect(client.getSnapshot().appVersion).toBe('v1.0.0');

    requests[0]!.onRawSSEChunk(
      'id: 10\nevent: notice\ndata: {"run_id":"r-sse","level":"info","message":"from-sse"}\n\n',
    );
    requests[0]!.onRawSSEChunk(
      'id: 11\nevent: run.start\ndata: {"seq":11,"type":"run.start","run_id":"r1","payload":{"session_id":"s1","title":"T","workspace_dir":"/w","run_id":"r1","model":"m"}}\n\n',
    );
    requests[0]!.onRawSSEChunk(
      'event: notice\ndata: {"level":"info","message":"no-id"}\n\n',
    );
    requests[0]!.onRawSSEChunk('event: notice\ndata: {bad-json}\n\n');
    requests[0]!.onEvent({ seq: 12, type: 'notice', run_id: 'r1', payload: { level: 'info', message: 'direct' } });
    expect(client.getSnapshot().session.lastSeq).toBe(12);
    expect(warnings).toHaveLength(1);

    // Transient HTTP 503 triggers reconnect with ?after_seq=12 and Last-Event-ID: 12.
    requests[0]!.onHttpError(503, 'unavailable', { 'x-app-version': 'v1.1.0' });
    expect(versionChanges).toEqual([{ previous: 'v1.0.0', current: 'v1.1.0' }]);
    expect(client.getSnapshot().appVersionChanged).toBe(true);
    expect(client.getSnapshot().connectionStatus).toBe('reconnecting');
    expect(client.getSnapshot().retryCount).toBe(1);

    manual.flushNextTimer();
    expect(requests).toHaveLength(2);
    expect(requests[1]?.url).toBe('/v1/sessions/s1/stream?after_seq=12');
    expect(requests[1]?.headers).toEqual({ 'Last-Event-ID': '12' });

    // Stale callbacks from old epoch (requests[0]) are strictly ignored.
    requests[0]!.onOpen();
    requests[0]!.onEvent({ seq: 99, type: 'notice', run_id: 'r1', payload: { level: 'info', message: 'stale' } });
    requests[0]!.onRawSSEChunk('id: 100\nevent: notice\ndata: {"level":"info","message":"stale"}\n\n');
    requests[0]!.onRawWSMessage('{"seq":101,"type":"notice","run_id":"r1","payload":{"level":"info","message":"stale"}}');
    requests[0]!.onHttpError(401);
    requests[0]!.onClose();
    requests[0]!.onError(new Error('stale'));
    expect(client.getSnapshot().session.lastSeq).toBe(12);

    // Transport error triggers backoff; retryNow() immediately reconnects.
    requests[1]!.onError(new Error('network reset'));
    expect(client.getSnapshot().connectionStatus).toBe('reconnecting');
    expect(client.retryNow()).toBe(true);
    expect(requests).toHaveLength(3);

    // Transport close triggers backoff; going offline pauses reconnect; online resumes!
    requests[2]!.onClose('eof');
    expect(client.getSnapshot().connectionStatus).toBe('reconnecting');
    client.setOnline(false);
    expect(client.getSnapshot().connectionStatus).toBe('offline');
    expect(client.retryNow()).toBe(false);
    client.connect(); // stays offline while offline
    expect(client.getSnapshot().connectionStatus).toBe('offline');

    client.setOnline(true);
    expect(requests).toHaveLength(4);

    // Also test WebSocket frame ingestion (valid + malformed).
    requests[3]!.onRawWSMessage(
      JSON.stringify({
        seq: 13,
        type: 'notice',
        run_id: 'r1',
        payload: { level: 'info', message: 'ws-ok' },
      }),
    );
    requests[3]!.onRawWSMessage('{not-json');
    expect(client.getSnapshot().session.lastSeq).toBe(13);

    // Disconnect stops all future reconnects cleanly.
    client.disconnect();
    expect(client.getSnapshot().connectionStatus).toBe('closed');
    expect(client.retryNow()).toBe(false);
    client.setOnline(false);
    client.setOnline(true);
    expect(client.getSnapshot().connectionStatus).toBe('closed');

    unsub();
  });

  it('opens circuit breaker with 0 retries on HTTP 401/403/404 and preserves unsent draft on 401', () => {
    for (const status of [401, 403, 404] as const) {
      const manual = createManualScheduler();
      const requests: StreamConnectRequest[] = [];
      const authExpired = vi.fn();

      const client = createStreamClient({
        url: '/v1/sessions/s1/stream',
        transport: 'ws',
        initialDraft: 'Keep my draft safe',
        scheduler: manual.scheduler,
        onAuthExpired: authExpired,
        connect: (req) => {
          requests.push(req);
          return { close: vi.fn() };
        },
      });

      client.setUnsentDraft('Unsent important prompt');
      expect(client.getUnsentDraft()).toBe('Unsent important prompt');

      client.connect();
      expect(requests).toHaveLength(1);
      requests[0]!.onHttpError(status);

      const snap = client.getSnapshot();
      expect(snap.connectionStatus).toBe('circuit_open');
      expect(snap.circuitBreakerStatus).toBe(status);
      expect(snap.retryCount).toBe(0);
      expect(manual.timers).toHaveLength(0);
      expect(snap.unsentDraft).toBe('Unsent important prompt');

      // Further connect/retryNow calls are blocked while circuit breaker is open.
      client.connect();
      expect(client.retryNow()).toBe(false);
      expect(requests).toHaveLength(1);

      if (status === 401) {
        expect(authExpired).toHaveBeenCalledWith({
          status: 401,
          preservedDraft: 'Unsent important prompt',
        });
      } else {
        expect(authExpired).not.toHaveBeenCalled();
      }

      // Resetting circuit breaker allows reconnect after re-login with draft intact.
      client.resetCircuitBreaker();
      expect(client.getSnapshot().connectionStatus).toBe('idle');
      expect(client.getUnsentDraft()).toBe('Unsent important prompt');
      client.resetCircuitBreaker(); // idempotent when already idle
      client.connect();
      expect(requests).toHaveLength(2);
    }
  });

  it('covers default scheduler (microtask fallback & rAF branch) and offline scheduling branch', async () => {
    const defaultScheduler = createDefaultStreamScheduler();

    // Microtask scheduleFrame execution & cancellation.
    const executed = vi.fn();
    defaultScheduler.scheduleFrame(executed);
    const cancelled = vi.fn();
    const cancelHandle = defaultScheduler.scheduleFrame(cancelled);
    cancelHandle.cancel();
    await Promise.resolve();
    expect(executed).toHaveBeenCalledTimes(1);
    expect(cancelled).not.toHaveBeenCalled();

    // setTimeout cancel works cleanly.
    const tFn = vi.fn();
    const tHandle = defaultScheduler.setTimeout(tFn, 50);
    tHandle.cancel();

    // Test rAF branch when globalThis.requestAnimationFrame is present.
    const g = globalThis as Record<string, unknown>;
    const origRaf = g['requestAnimationFrame'];
    const origCaf = g['cancelAnimationFrame'];
    try {
      const rafCallbacks = new Map<number, () => void>();
      let nextId = 1;
      g['requestAnimationFrame'] = (cb: () => void) => {
        const id = nextId++;
        rafCallbacks.set(id, cb);
        return id;
      };
      g['cancelAnimationFrame'] = (id: number) => {
        rafCallbacks.delete(id);
      };
      const rafScheduler = createDefaultStreamScheduler();
      const rafFn = vi.fn();
      const h = rafScheduler.scheduleFrame(rafFn);
      expect(rafCallbacks.size).toBe(1);
      h.cancel();
      expect(rafCallbacks.size).toBe(0);
    } finally {
      if (origRaf !== undefined) g['requestAnimationFrame'] = origRaf;
      else delete g['requestAnimationFrame'];
      if (origCaf !== undefined) g['cancelAnimationFrame'] = origCaf;
      else delete g['cancelAnimationFrame'];
    }

    // StreamClient without connect callback, plus onStateChange, default clock, and SSE re-entrancy disconnect.
    const noConnectClient = createStreamClient({ url: '/v1/stream' });
    noConnectClient.connect();
    expect(noConnectClient.getSnapshot().connectionStatus).toBe('idle');

    const manual2 = createManualScheduler();
    const stateChanges = vi.fn();
    let connReq: StreamConnectRequest | null = null;
    const reentrantClient = createStreamClient({
      url: '/v1/stream',
      scheduler: manual2.scheduler,
      onStateChange: stateChanges,
      onCustomEvent: () => {
        reentrantClient.disconnect();
      },
      connect: (req) => {
        connReq = req;
        return { close: vi.fn() };
      },
    });
    reentrantClient.connect();
    connReq!.onClose('drop'); // exercises default clock in scheduleReconnect
    manual2.flushNextTimer();
    // Single chunk with 2 frames: 1st triggers disconnect(), 2nd is ignored cleanly!
    connReq!.onRawSSEChunk(
      'id: 1\nevent: custom.host.stop\ndata: {"ok":true}\n\n' +
        'id: 2\nevent: notice\ndata: {"level":"info","message":"ignored"}\n\n',
    );
    expect(reentrantClient.getSnapshot().connectionStatus).toBe('closed');
    expect(reentrantClient.getSnapshot().session.notices).toHaveLength(0);
    expect(stateChanges).toHaveBeenCalled();

    // Coalescing delta with default scheduler invokes scheduled flush callback.
    noConnectClient.ingest({
      seq: 1,
      type: 'think.delta',
      run_id: 'r1',
      payload: { delta: 'auto-flush' },
    });
    await Promise.resolve();
    expect(noConnectClient.getSnapshot().session.activeRun?.thinking.full).toBe(
      'auto-flush',
    );
  });
});
