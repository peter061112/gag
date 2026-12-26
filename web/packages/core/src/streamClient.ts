/**
 * Unified headless SSE/WebSocket streaming state machine and pure sessionReducer.
 *
 * Guarantees:
 * - All 17 canonical wire events + `custom.<ns>.<name>` transparent passthrough
 *   + strict unknown-event rejection
 * - `(run_id, seq)` idempotent deduplication & monotonic sequence tracking
 * - rAF / microtask delta coalescing for `think.delta`, `content.delta`, `tool.output.delta`
 * - 64 KiB rolling streaming preview cap (preserving authoritative full payloads)
 * - `?after_seq=` & `Last-Event-ID` reconnect with exponential backoff + jitter
 * - Full state reset on `snapshot` (`initial` | `ring_overflow` | `bridge_resync`)
 * - Circuit breaker with 0 retries on HTTP 401/403/404, preserving unsent draft on 401
 * - `X-App-Version` change detection
 *
 * Zero DOM or React dependencies.
 */

import {
  STREAM_PREVIEW_CAP_BYTES,
  computeUsageSummary,
  isCustomEventType,
  isDeltaEventType,
  validateWireEvent,
  type ApprovalRequestPayload,
  type ArtifactRef,
  type ArtifactUpsertPayload,
  type AskUserRequestPayload,
  type CompactionNoticePayload,
  type ContentDeltaPayload,
  type CustomEventType,
  type EffortLevel,
  type NoticePayload,
  type PermissionMode,
  type RunDonePayload,
  type RunErrorPayload,
  type RunStartPayload,
  type SnapshotPayload,
  type SnapshotReason,
  type SourceRef,
  type SteerEventPayload,
  type StepUpdatePayload,
  type SubagentUpdatePayload,
  type TaskItem,
  type TaskSyncPayload,
  type ThinkDeltaPayload,
  type ToolOutputDeltaPayload,
  type UsageSummary,
  type UsageUpdatePayload,
  type WireEventEnvelope,
} from './events.js';
import { isSafeHttpUrl } from './urlGuard.js';

export const CIRCUIT_BREAKER_STATUSES = [401, 403, 404] as const;
export type CircuitBreakerStatus = (typeof CIRCUIT_BREAKER_STATUSES)[number];

const CIRCUIT_BREAKER_SET: ReadonlySet<number> = new Set<number>(
  CIRCUIT_BREAKER_STATUSES,
);

export const DEFAULT_INITIAL_RETRY_DELAY_MS = 500;
export const DEFAULT_MAX_RETRY_DELAY_MS = 15_000;
export const DEFAULT_BACKOFF_FACTOR = 2;
export const DEFAULT_JITTER_RATIO = 0.25;

export function isCircuitBreakerStatus(
  status: number,
): status is CircuitBreakerStatus {
  return CIRCUIT_BREAKER_SET.has(status);
}

// ---------------------------------------------------------------------------
// Pure UTF-8 Byte Length & 64 KiB Rolling Tail Preview Helpers (Zero Buffer/DOM)
// ---------------------------------------------------------------------------

export function utf8ByteLength(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      bytes += 4;
      i += 1;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

export function sliceUtf8Tail(text: string, maxBytes: number): string {
  if (utf8ByteLength(text) <= maxBytes) {
    return text;
  }
  let bytes = 0;
  let start = text.length;
  for (let i = text.length - 1; i >= 0; i -= 1) {
    const code = text.charCodeAt(i);
    let charBytes = 1;
    let step = 1;
    if (code >= 0xdc00 && code <= 0xdfff && i > 0) {
      charBytes = 4;
      step = 2;
    } else if (code > 0x7ff) {
      charBytes = 3;
    } else if (code > 0x7f) {
      charBytes = 2;
    }
    if (bytes + charBytes > maxBytes) {
      break;
    }
    bytes += charBytes;
    start = i - (step - 1);
    if (step === 2) {
      i -= 1;
    }
  }
  return text.slice(start);
}

export interface RollingBuffer {
  full: string;
  preview: string;
  totalBytes: number;
  previewBytes: number;
  previewTruncated: boolean;
}

function createEmptyRollingBuffer(): RollingBuffer {
  return {
    full: '',
    preview: '',
    totalBytes: 0,
    previewBytes: 0,
    previewTruncated: false,
  };
}

export function appendRollingBuffer(
  buffer: RollingBuffer,
  chunk: string,
  maxPreviewBytes = STREAM_PREVIEW_CAP_BYTES,
): RollingBuffer {
  if (chunk.length === 0) {
    return buffer;
  }
  const chunkBytes = utf8ByteLength(chunk);
  const nextFull = buffer.full + chunk;
  const nextTotalBytes = buffer.totalBytes + chunkBytes;
  if (nextTotalBytes <= maxPreviewBytes) {
    return {
      full: nextFull,
      preview: nextFull,
      totalBytes: nextTotalBytes,
      previewBytes: nextTotalBytes,
      previewTruncated: false,
    };
  }
  const combined = buffer.preview + chunk;
  const preview = sliceUtf8Tail(combined, maxPreviewBytes);
  return {
    full: nextFull,
    preview,
    totalBytes: nextTotalBytes,
    previewBytes: utf8ByteLength(preview),
    previewTruncated: true,
  };
}

// ---------------------------------------------------------------------------
// Session State & Pure Reducer
// ---------------------------------------------------------------------------

export interface ToolOutputState {
  toolCallId: string;
  stream: string;
  output: RollingBuffer;
  lastChunkIndex: number;
  eof: boolean;
  artifactRef?: ArtifactRef;
}

export interface ActiveRunState {
  runId: string;
  model: string;
  effort?: EffortLevel;
  ultraConcurrent: boolean;
  permissionMode?: PermissionMode;
  status: 'streaming' | 'done' | 'error';
  thinking: RollingBuffer;
  content: RollingBuffer;
  thinkingCollapsed: boolean;
  firstContentReceived: boolean;
  stopReason?: string;
  leafEntryId?: string;
  error?: RunErrorPayload;
}

export interface CompactionState {
  phase: 'idle' | 'start' | 'done' | 'failed';
  count: number;
  lastSavedTokens: number;
  lastNotice?: CompactionNoticePayload;
}

export interface SessionState {
  sessionId: string;
  title: string;
  workspaceDir: string;
  headEntryId: string;
  contentRev: number;
  status: string;
  pinned: boolean;
  archived: boolean;
  visibility?: string;
  lastSeq: number;
  lastSeqByRun: Record<string, number>;
  seenEventKeys: Record<string, true>;
  lastSnapshotReason: SnapshotReason | null;
  snapshotResetCount: number;
  activeRun: ActiveRunState | null;
  steps: Record<string, StepUpdatePayload>;
  toolOutputs: Record<string, ToolOutputState>;
  subagents: Record<string, SubagentUpdatePayload>;
  tasks: TaskItem[];
  taskTurns: TaskItem[][];
  artifacts: Record<string, ArtifactUpsertPayload>;
  activeCapabilities: string[];
  usage: UsageUpdatePayload | null;
  usageSummary: UsageSummary | null;
  compaction: CompactionState;
  notices: NoticePayload[];
  pendingAskUser: AskUserRequestPayload | null;
  pendingApprovals: Record<string, ApprovalRequestPayload>;
  activeSteers: SteerEventPayload[];
  droppedDuplicates: number;
}

export function createInitialSessionState(sessionId = ''): SessionState {
  return {
    sessionId,
    title: '',
    workspaceDir: '',
    headEntryId: '',
    contentRev: 0,
    status: 'idle',
    pinned: false,
    archived: false,
    lastSeq: 0,
    lastSeqByRun: {},
    seenEventKeys: {},
    lastSnapshotReason: null,
    snapshotResetCount: 0,
    activeRun: null,
    steps: {},
    toolOutputs: {},
    subagents: {},
    tasks: [],
    taskTurns: [],
    artifacts: {},
    activeCapabilities: [],
    usage: null,
    usageSummary: null,
    compaction: {
      phase: 'idle',
      count: 0,
      lastSavedTokens: 0,
    },
    notices: [],
    pendingAskUser: null,
    pendingApprovals: {},
    activeSteers: [],
    droppedDuplicates: 0,
  };
}

function dedupKey(runId: string, seq: number): string {
  return `${runId}\u001f${seq}`;
}

function isDuplicateEvent(state: SessionState, event: WireEventEnvelope): boolean {
  if (event.seq <= 0) {
    return false;
  }
  const key = dedupKey(event.run_id, event.seq);
  if (state.seenEventKeys[key]) {
    return true;
  }
  const runHighWater = state.lastSeqByRun[event.run_id];
  if (runHighWater !== undefined && event.seq <= runHighWater) {
    return true;
  }
  return false;
}

function recordSequence(
  state: SessionState,
  event: WireEventEnvelope,
): Pick<SessionState, 'lastSeq' | 'lastSeqByRun' | 'seenEventKeys'> {
  if (event.seq <= 0) {
    return {
      lastSeq: state.lastSeq,
      lastSeqByRun: state.lastSeqByRun,
      seenEventKeys: state.seenEventKeys,
    };
  }
  const nextLastSeq = Math.max(state.lastSeq, event.seq);
  const prevRunSeq = state.lastSeqByRun[event.run_id] ?? 0;
  const nextLastSeqByRun: Record<string, number> = {
    ...state.lastSeqByRun,
    [event.run_id]: Math.max(prevRunSeq, event.seq),
  };
  const nextSeenKeys: Record<string, true> = {
    ...state.seenEventKeys,
    [dedupKey(event.run_id, event.seq)]: true,
  };
  return {
    lastSeq: nextLastSeq,
    lastSeqByRun: nextLastSeqByRun,
    seenEventKeys: nextSeenKeys,
  };
}

function ensureActiveRun(
  state: SessionState,
  runId: string,
): ActiveRunState {
  if (state.activeRun && state.activeRun.runId === runId) {
    return state.activeRun;
  }
  return {
    runId,
    model: '',
    ultraConcurrent: false,
    status: 'streaming',
    thinking: createEmptyRollingBuffer(),
    content: createEmptyRollingBuffer(),
    thinkingCollapsed: false,
    firstContentReceived: false,
  };
}

function filterSafeSources(sources?: SourceRef[]): SourceRef[] | undefined {
  if (!sources) {
    return undefined;
  }
  return sources.filter((src) => isSafeHttpUrl(src.url));
}

function applySnapshot(
  state: SessionState,
  event: WireEventEnvelope<'snapshot'>,
): SessionState {
  const p: SnapshotPayload = event.payload;
  const subagents: Record<string, SubagentUpdatePayload> = {};
  for (const sa of p.subagents ?? []) {
    subagents[sa.subagent_id] = sa;
  }
  const artifacts: Record<string, ArtifactUpsertPayload> = {};
  for (const art of p.artifacts ?? []) {
    artifacts[art.id] = art;
  }
  const nextLastSeq = Math.max(p.last_seq, event.seq);
  const runId = p.run_id ?? event.run_id;
  const lastSeqByRun: Record<string, number> = {};
  const seenEventKeys: Record<string, true> = {};
  if (nextLastSeq > 0) {
    lastSeqByRun[runId] = nextLastSeq;
    seenEventKeys[dedupKey(runId, nextLastSeq)] = true;
  }

  return {
    ...createInitialSessionState(p.session_id),
    title: p.title ?? '',
    workspaceDir: p.workspace_dir ?? '',
    headEntryId: p.head_entry_id ?? '',
    contentRev: p.content_rev ?? 0,
    status: p.status ?? 'idle',
    lastSeq: nextLastSeq,
    lastSeqByRun,
    seenEventKeys,
    lastSnapshotReason: p.reason,
    snapshotResetCount: state.snapshotResetCount + 1,
    tasks: p.tasks ? [...p.tasks] : [],
    taskTurns: p.tasks && p.tasks.length > 0 ? [[...p.tasks]] : [],
    subagents,
    artifacts,
    activeCapabilities: p.active_capabilities ? [...p.active_capabilities] : [],
    usage: p.usage ?? null,
    usageSummary: p.usage ? computeUsageSummary(p.usage) : null,
    droppedDuplicates: state.droppedDuplicates,
  };
}

export interface ReducerOptions {
  maxPreviewBytes?: number;
}

export function sessionReducer(
  state: SessionState,
  event: WireEventEnvelope,
  options: ReducerOptions = {},
): SessionState {
  const maxPreviewBytes = options.maxPreviewBytes ?? STREAM_PREVIEW_CAP_BYTES;

  if (event.type === 'snapshot') {
    return applySnapshot(state, event as WireEventEnvelope<'snapshot'>);
  }

  if (isDuplicateEvent(state, event)) {
    return {
      ...state,
      droppedDuplicates: state.droppedDuplicates + 1,
    };
  }

  const seqPatch = recordSequence(state, event);

  if (isCustomEventType(event.type)) {
    // Custom extension events preserve monotonic seq ordering with zero core state side effects.
    return { ...state, ...seqPatch };
  }

  switch (event.type) {
    case 'run.start': {
      const p = event.payload as RunStartPayload;
      const runId = p.run_id || event.run_id;
      return {
        ...state,
        ...seqPatch,
        sessionId: p.session_id || state.sessionId,
        title: p.title || state.title,
        workspaceDir: p.workspace_dir || state.workspaceDir,
        status: 'streaming',
        activeRun: {
          runId,
          model: p.model,
          effort: p.effort,
          ultraConcurrent: Boolean(p.ultra_concurrent),
          permissionMode: p.permission_mode,
          status: 'streaming',
          thinking: createEmptyRollingBuffer(),
          content: createEmptyRollingBuffer(),
          thinkingCollapsed: false,
          firstContentReceived: false,
        },
      };
    }

    case 'think.delta': {
      const p = event.payload as ThinkDeltaPayload;
      const run = ensureActiveRun(state, event.run_id);
      return {
        ...state,
        ...seqPatch,
        status: 'streaming',
        activeRun: {
          ...run,
          thinking: appendRollingBuffer(run.thinking, p.delta, maxPreviewBytes),
        },
      };
    }

    case 'content.delta': {
      const p = event.payload as ContentDeltaPayload;
      const run = ensureActiveRun(state, event.run_id);
      return {
        ...state,
        ...seqPatch,
        status: 'streaming',
        activeRun: {
          ...run,
          content: appendRollingBuffer(run.content, p.delta, maxPreviewBytes),
          firstContentReceived: true,
          thinkingCollapsed: true,
        },
      };
    }

    case 'tool.output.delta': {
      const p = event.payload as ToolOutputDeltaPayload;
      const existing = state.toolOutputs[p.tool_call_id] ?? {
        toolCallId: p.tool_call_id,
        stream: p.stream,
        output: createEmptyRollingBuffer(),
        lastChunkIndex: -1,
        eof: false,
      };
      const nextOutput = p.chunk
        ? appendRollingBuffer(existing.output, p.chunk, maxPreviewBytes)
        : existing.output;
      return {
        ...state,
        ...seqPatch,
        toolOutputs: {
          ...state.toolOutputs,
          [p.tool_call_id]: {
            toolCallId: p.tool_call_id,
            stream: p.stream,
            output: nextOutput,
            lastChunkIndex: p.chunk_index,
            eof: p.eof,
            artifactRef: p.artifact_ref ?? existing.artifactRef,
          },
        },
      };
    }

    case 'step.update': {
      const rawStep = event.payload as StepUpdatePayload;
      const sanitizedStep: StepUpdatePayload = {
        ...rawStep,
        sources: filterSafeSources(rawStep.sources),
      };
      const stepKey = rawStep.step_id ?? rawStep.tool_call_id ?? `seq_${event.seq}`;

      let nextCapabilities = state.activeCapabilities;
      if (rawStep.capability_changed) {
        if (rawStep.capability_changed.active) {
          nextCapabilities = [...rawStep.capability_changed.active];
        } else {
          const capSet = new Set(state.activeCapabilities);
          for (const cap of rawStep.capability_changed.activated ?? []) {
            capSet.add(cap);
          }
          for (const cap of rawStep.capability_changed.deactivated ?? []) {
            capSet.delete(cap);
          }
          nextCapabilities = Array.from(capSet);
        }
      }

      let nextArtifacts = state.artifacts;
      if (rawStep.artifacts_update) {
        nextArtifacts = { ...state.artifacts };
        for (const added of rawStep.artifacts_update.added ?? []) {
          nextArtifacts[added.id] = added;
        }
        for (const updated of rawStep.artifacts_update.updated ?? []) {
          nextArtifacts[updated.id] = updated;
        }
        for (const removedId of rawStep.artifacts_update.removed ?? []) {
          delete nextArtifacts[removedId];
        }
      }

      const meta = rawStep.session_meta_update;
      return {
        ...state,
        ...seqPatch,
        steps: {
          ...state.steps,
          [stepKey]: sanitizedStep,
        },
        activeCapabilities: nextCapabilities,
        artifacts: nextArtifacts,
        headEntryId: rawStep.tree_update?.head_entry_id ?? state.headEntryId,
        title: meta?.title ?? state.title,
        pinned: meta?.pinned ?? state.pinned,
        archived: meta?.archived ?? state.archived,
        visibility: meta?.visibility ?? state.visibility,
      };
    }

    case 'subagent.update': {
      const p = event.payload as SubagentUpdatePayload;
      return {
        ...state,
        ...seqPatch,
        subagents: {
          ...state.subagents,
          [p.subagent_id]: p,
        },
      };
    }

    case 'task.sync': {
      const p = event.payload as TaskSyncPayload;
      const snapshot = [...p.tasks];
      return {
        ...state,
        ...seqPatch,
        tasks: snapshot,
        taskTurns: [...state.taskTurns, snapshot],
      };
    }

    case 'artifact.upsert': {
      const p = event.payload as ArtifactUpsertPayload;
      return {
        ...state,
        ...seqPatch,
        artifacts: {
          ...state.artifacts,
          [p.id]: p,
        },
      };
    }

    case 'usage.update': {
      const p = event.payload as UsageUpdatePayload;
      return {
        ...state,
        ...seqPatch,
        usage: p,
        usageSummary: computeUsageSummary(p),
      };
    }

    case 'compaction.notice': {
      const p = event.payload as CompactionNoticePayload;
      return {
        ...state,
        ...seqPatch,
        compaction: {
          phase: p.phase,
          count:
            p.phase === 'done'
              ? state.compaction.count + 1
              : state.compaction.count,
          lastSavedTokens:
            p.tokens_saved ?? state.compaction.lastSavedTokens,
          lastNotice: p,
        },
      };
    }

    case 'notice': {
      const p = event.payload as NoticePayload;
      return {
        ...state,
        ...seqPatch,
        notices: [...state.notices, p],
      };
    }

    case 'ask_user.request': {
      const p = event.payload as AskUserRequestPayload;
      return {
        ...state,
        ...seqPatch,
        pendingAskUser: p,
      };
    }

    case 'approval.request': {
      const p = event.payload as ApprovalRequestPayload;
      return {
        ...state,
        ...seqPatch,
        pendingApprovals: {
          ...state.pendingApprovals,
          [p.request_id]: p,
        },
      };
    }

    case 'steer.event': {
      const p = event.payload as SteerEventPayload;
      return {
        ...state,
        ...seqPatch,
        activeSteers: [...state.activeSteers, p],
      };
    }

    case 'run.done': {
      const p = event.payload as RunDonePayload;
      const run = ensureActiveRun(state, p.run_id || event.run_id);
      const nextUsage = p.usage ?? state.usage;
      return {
        ...state,
        ...seqPatch,
        status: 'done',
        headEntryId: p.leaf_entry_id ?? state.headEntryId,
        usage: nextUsage,
        usageSummary: nextUsage ? computeUsageSummary(nextUsage) : null,
        activeSteers: [],
        activeRun: {
          ...run,
          status: 'done',
          stopReason: p.stop_reason,
          leafEntryId: p.leaf_entry_id,
        },
      };
    }

    case 'run.error': {
      const p = event.payload as RunErrorPayload;
      const run = ensureActiveRun(state, event.run_id);
      return {
        ...state,
        ...seqPatch,
        status: 'error',
        headEntryId: p.leaf_entry_id ?? state.headEntryId,
        activeRun: {
          ...run,
          status: 'error',
          leafEntryId: p.leaf_entry_id,
          error: p,
        },
      };
    }
  }
}

// ---------------------------------------------------------------------------
// Incremental SSE Frame Parser
// ---------------------------------------------------------------------------

export interface ParsedSSEFrame {
  id?: string;
  event: string;
  data: string;
}

export interface SSEParser {
  push(chunk: string): void;
  reset(): void;
}

export function createSSEParser(
  onFrame: (frame: ParsedSSEFrame) => void,
): SSEParser {
  let buffer = '';
  let currentId: string | undefined;
  let currentEvent = 'message';
  let dataLines: string[] = [];

  function dispatch(): void {
    if (dataLines.length === 0) {
      currentId = undefined;
      currentEvent = 'message';
      return;
    }
    const frame: ParsedSSEFrame = {
      id: currentId,
      event: currentEvent,
      data: dataLines.join('\n'),
    };
    currentId = undefined;
    currentEvent = 'message';
    dataLines = [];
    onFrame(frame);
  }

  function processLine(rawLine: string): void {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    if (line.length === 0) {
      dispatch();
      return;
    }
    if (line.startsWith(':')) {
      return;
    }
    const colonIdx = line.indexOf(':');
    const field = colonIdx >= 0 ? line.slice(0, colonIdx) : line;
    let value = colonIdx >= 0 ? line.slice(colonIdx + 1) : '';
    if (value.startsWith(' ')) {
      value = value.slice(1);
    }
    if (field === 'id') {
      currentId = value;
    } else if (field === 'event') {
      currentEvent = value;
    } else if (field === 'data') {
      dataLines.push(value);
    }
  }

  return {
    push(chunk: string): void {
      buffer += chunk;
      let nlIdx = buffer.indexOf('\n');
      while (nlIdx >= 0) {
        const line = buffer.slice(0, nlIdx);
        buffer = buffer.slice(nlIdx + 1);
        processLine(line);
        nlIdx = buffer.indexOf('\n');
      }
    },
    reset(): void {
      buffer = '';
      currentId = undefined;
      currentEvent = 'message';
      dataLines = [];
    },
  };
}

// ---------------------------------------------------------------------------
// Backoff & Reconnect URL Helpers
// ---------------------------------------------------------------------------

export interface BackoffOptions {
  initialDelayMs?: number;
  maxDelayMs?: number;
  factor?: number;
  jitterRatio?: number;
  random?: () => number;
}

export function computeBackoffDelayMs(
  attempt: number,
  options: BackoffOptions = {},
): number {
  const initial = options.initialDelayMs ?? DEFAULT_INITIAL_RETRY_DELAY_MS;
  const maxDelay = options.maxDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS;
  const factor = options.factor ?? DEFAULT_BACKOFF_FACTOR;
  const jitterRatio = options.jitterRatio ?? DEFAULT_JITTER_RATIO;
  const rand = options.random ?? Math.random;

  const base = Math.min(maxDelay, initial * Math.pow(factor, Math.max(0, attempt)));
  const spread = base * jitterRatio;
  const offset = (rand() * 2 - 1) * spread;
  return Math.max(0, Math.round(base + offset));
}

export function buildReconnectUrl(baseUrl: string, afterSeq: number): string {
  if (afterSeq <= 0) {
    return baseUrl;
  }
  const hashIdx = baseUrl.indexOf('#');
  const hash = hashIdx >= 0 ? baseUrl.slice(hashIdx) : '';
  const withoutHash = hashIdx >= 0 ? baseUrl.slice(0, hashIdx) : baseUrl;

  const qIdx = withoutHash.indexOf('?');
  const path = qIdx >= 0 ? withoutHash.slice(0, qIdx) : withoutHash;
  const query = qIdx >= 0 ? withoutHash.slice(qIdx + 1) : '';

  const parts = query
    .split('&')
    .filter((part) => part.length > 0 && !part.startsWith('after_seq='));
  parts.push(`after_seq=${afterSeq}`);

  return `${path}?${parts.join('&')}${hash}`;
}

export function extractHeaderCaseInsensitive(
  headers: Readonly<Record<string, string>> | undefined,
  headerName: string,
): string | null {
  if (!headers) {
    return null;
  }
  const target = headerName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      const trimmed = v.trim();
      return trimmed.length > 0 ? trimmed : null;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// StreamClient Transport & Runtime Interfaces
// ---------------------------------------------------------------------------

export type StreamTransportKind = 'sse' | 'ws';

export type StreamConnectionStatus =
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'offline'
  | 'circuit_open'
  | 'closed';

export interface StreamConnectRequest {
  url: string;
  transport: StreamTransportKind;
  afterSeq: number;
  headers: Record<string, string>;
  onOpen: (meta?: { headers?: Record<string, string> }) => void;
  onEvent: (rawEvent: unknown) => void;
  onRawSSEChunk: (chunk: string) => void;
  onRawWSMessage: (rawJson: string) => void;
  onHttpError: (
    status: number,
    message?: string,
    headers?: Record<string, string>,
  ) => void;
  onClose: (reason?: string) => void;
  onError: (error: Error) => void;
}

export interface StreamConnectionHandle {
  close(): void;
}

export type StreamTransportConnect = (
  req: StreamConnectRequest,
) => StreamConnectionHandle;

export interface TimerHandle {
  cancel(): void;
}

export interface StreamScheduler {
  scheduleFrame(cb: () => void): TimerHandle;
  setTimeout(cb: () => void, delayMs: number): TimerHandle;
}

type GlobalTimerFns = {
  requestAnimationFrame?: (cb: () => void) => number;
  cancelAnimationFrame?: (id: number) => void;
  queueMicrotask?: (cb: () => void) => void;
  setTimeout: (cb: () => void, ms: number) => unknown;
  clearTimeout: (handle: unknown) => void;
};

export function createDefaultStreamScheduler(): StreamScheduler {
  const g = globalThis as unknown as GlobalTimerFns;
  return {
    scheduleFrame(cb: () => void): TimerHandle {
      if (
        typeof g.requestAnimationFrame === 'function' &&
        typeof g.cancelAnimationFrame === 'function'
      ) {
        const id = g.requestAnimationFrame(cb);
        return {
          cancel: () => {
            g.cancelAnimationFrame!(id);
          },
        };
      }
      let cancelled = false;
      g.queueMicrotask!(() => {
        if (!cancelled) {
          cb();
        }
      });
      return {
        cancel: () => {
          cancelled = true;
        },
      };
    },
    setTimeout(cb: () => void, delayMs: number): TimerHandle {
      const id = g.setTimeout(cb, delayMs);
      return {
        cancel: () => {
          g.clearTimeout(id);
        },
      };
    },
  };
}

export interface AuthExpiredInfo {
  status: 401;
  preservedDraft: string;
}

export interface AppVersionChangeInfo {
  previous: string;
  current: string;
}

export interface ProtocolWarningInfo {
  reason: string;
  raw: unknown;
}

export interface StreamClientSnapshot {
  connectionStatus: StreamConnectionStatus;
  transport: StreamTransportKind;
  retryAttempt: number;
  retryCount: number;
  nextRetryAtMs: number | null;
  circuitBreakerStatus: CircuitBreakerStatus | null;
  appVersion: string | null;
  latestAppVersion: string | null;
  appVersionChanged: boolean;
  unsentDraft: string;
  coalescedDeltaCount: number;
  coalescedBatchCount: number;
  rejectedEventCount: number;
  session: SessionState;
}

export interface StreamClientOptions {
  url: string;
  sessionId?: string;
  transport?: StreamTransportKind;
  connect?: StreamTransportConnect;
  scheduler?: StreamScheduler;
  now?: () => number;
  backoff?: BackoffOptions;
  maxPreviewBytes?: number;
  initialDraft?: string;
  onStateChange?: (snapshot: StreamClientSnapshot) => void;
  onCustomEvent?: (event: WireEventEnvelope<CustomEventType>) => void;
  onProtocolWarning?: (warning: ProtocolWarningInfo) => void;
  onAuthExpired?: (info: AuthExpiredInfo) => void;
  onAppVersionChange?: (info: AppVersionChangeInfo) => void;
}

export interface StreamClient {
  connect(): void;
  disconnect(): void;
  retryNow(): boolean;
  resetCircuitBreaker(): void;
  setOnline(online: boolean): void;
  setUnsentDraft(draft: string): void;
  getUnsentDraft(): string;
  inspectResponseHeaders(headers?: Readonly<Record<string, string>>): void;
  ingest(rawEvent: unknown): boolean;
  flushPendingDeltas(): void;
  getSnapshot(): StreamClientSnapshot;
  subscribe(listener: (snapshot: StreamClientSnapshot) => void): () => void;
}

export function createStreamClient(options: StreamClientOptions): StreamClient {
  const transportKind: StreamTransportKind = options.transport ?? 'sse';
  const scheduler = options.scheduler ?? createDefaultStreamScheduler();
  const clock = options.now ?? (() => Date.now());
  const maxPreviewBytes = options.maxPreviewBytes ?? STREAM_PREVIEW_CAP_BYTES;

  let session = createInitialSessionState(options.sessionId ?? '');
  let connectionStatus: StreamConnectionStatus = 'idle';
  let retryAttempt = 0;
  let retryCount = 0;
  let nextRetryAtMs: number | null = null;
  let circuitBreakerStatus: CircuitBreakerStatus | null = null;
  let appVersion: string | null = null;
  let latestAppVersion: string | null = null;
  let appVersionChanged = false;
  let unsentDraft = options.initialDraft ?? '';
  let online = true;
  let closed = false;
  let coalescedDeltaCount = 0;
  let coalescedBatchCount = 0;
  let rejectedEventCount = 0;

  let activeConn: StreamConnectionHandle | null = null;
  let retryTimer: TimerHandle | null = null;
  let frameTimer: TimerHandle | null = null;
  let pendingDeltas: WireEventEnvelope[] = [];
  let connectionEpoch = 0;

  const listeners = new Set<(snapshot: StreamClientSnapshot) => void>();
  if (options.onStateChange) {
    listeners.add(options.onStateChange);
  }

  function getSnapshot(): StreamClientSnapshot {
    return {
      connectionStatus,
      transport: transportKind,
      retryAttempt,
      retryCount,
      nextRetryAtMs,
      circuitBreakerStatus,
      appVersion,
      latestAppVersion,
      appVersionChanged,
      unsentDraft,
      coalescedDeltaCount,
      coalescedBatchCount,
      rejectedEventCount,
      session,
    };
  }

  function emit(): void {
    const snap = getSnapshot();
    for (const listener of listeners) {
      listener(snap);
    }
  }

  function cancelRetryTimer(): void {
    if (retryTimer) {
      retryTimer.cancel();
      retryTimer = null;
    }
    nextRetryAtMs = null;
  }

  function cancelFrameTimer(): void {
    if (frameTimer) {
      frameTimer.cancel();
      frameTimer = null;
    }
  }

  function closeActiveConnection(): void {
    connectionEpoch += 1;
    if (activeConn) {
      const conn = activeConn;
      activeConn = null;
      conn.close();
    }
  }

  function flushPendingDeltas(): void {
    cancelFrameTimer();
    if (pendingDeltas.length === 0) {
      return;
    }
    const batch = pendingDeltas;
    pendingDeltas = [];
    coalescedBatchCount += 1;

    for (const deltaEvent of batch) {
      session = sessionReducer(session, deltaEvent, { maxPreviewBytes });
    }
    emit();
  }

  function enqueueCoalescedDelta(event: WireEventEnvelope): void {
    coalescedDeltaCount += 1;
    const last = pendingDeltas[pendingDeltas.length - 1];

    if (
      last &&
      last.type === event.type &&
      last.run_id === event.run_id
    ) {
      if (event.type === 'think.delta') {
        const prevPayload = last.payload as ThinkDeltaPayload;
        const nextPayload = event.payload as ThinkDeltaPayload;
        pendingDeltas[pendingDeltas.length - 1] = {
          ...event,
          payload: {
            ...nextPayload,
            delta: prevPayload.delta + nextPayload.delta,
          },
        };
      } else if (event.type === 'content.delta') {
        const prevPayload = last.payload as ContentDeltaPayload;
        const nextPayload = event.payload as ContentDeltaPayload;
        pendingDeltas[pendingDeltas.length - 1] = {
          ...event,
          payload: {
            ...nextPayload,
            delta: prevPayload.delta + nextPayload.delta,
          },
        };
      } else {
        const prevPayload = last.payload as ToolOutputDeltaPayload;
        const nextPayload = event.payload as ToolOutputDeltaPayload;
        if (
          prevPayload.tool_call_id === nextPayload.tool_call_id &&
          prevPayload.stream === nextPayload.stream &&
          !prevPayload.artifact_ref &&
          !nextPayload.artifact_ref &&
          !prevPayload.eof
        ) {
          pendingDeltas[pendingDeltas.length - 1] = {
            ...event,
            payload: {
              ...nextPayload,
              chunk: (prevPayload.chunk ?? '') + (nextPayload.chunk ?? ''),
            },
          };
        } else {
          pendingDeltas.push(event);
        }
      }
    } else {
      pendingDeltas.push(event);
    }

    if (!frameTimer) {
      frameTimer = scheduler.scheduleFrame(() => {
        frameTimer = null;
        flushPendingDeltas();
      });
    }
  }

  function isPendingDuplicate(event: WireEventEnvelope): boolean {
    if (event.seq <= 0) {
      return false;
    }
    if (session.seenEventKeys[dedupKey(event.run_id, event.seq)]) {
      return true;
    }
    const sessionRunSeq = session.lastSeqByRun[event.run_id];
    if (sessionRunSeq !== undefined && event.seq <= sessionRunSeq) {
      return true;
    }
    for (const pending of pendingDeltas) {
      if (pending.run_id === event.run_id && event.seq <= pending.seq) {
        return true;
      }
    }
    return false;
  }

  function ingest(rawEvent: unknown): boolean {
    const validated = validateWireEvent(rawEvent);
    if (!validated.ok) {
      rejectedEventCount += 1;
      options.onProtocolWarning?.({ reason: validated.error, raw: rawEvent });
      emit();
      return false;
    }

    const event = validated.event;
    if (isDeltaEventType(event.type)) {
      if (isPendingDuplicate(event)) {
        session = {
          ...session,
          droppedDuplicates: session.droppedDuplicates + 1,
        };
        emit();
        return true;
      }
      enqueueCoalescedDelta(event);
      return true;
    }

    // Flush any queued deltas first so control/custom events preserve strict causal order.
    if (pendingDeltas.length > 0) {
      flushPendingDeltas();
    }

    const prevDuplicates = session.droppedDuplicates;
    session = sessionReducer(session, event, { maxPreviewBytes });
    const wasDuplicate = session.droppedDuplicates > prevDuplicates;

    if (!wasDuplicate && isCustomEventType(event.type)) {
      options.onCustomEvent?.(event as WireEventEnvelope<CustomEventType>);
    }

    emit();
    return true;
  }

  function inspectResponseHeaders(
    headers?: Readonly<Record<string, string>>,
  ): void {
    const version = extractHeaderCaseInsensitive(headers, 'x-app-version');
    if (!version) {
      return;
    }
    if (appVersion === null) {
      appVersion = version;
      latestAppVersion = version;
      emit();
      return;
    }
    if (version !== latestAppVersion) {
      const previous = appVersion;
      latestAppVersion = version;
      appVersionChanged = version !== previous;
      options.onAppVersionChange?.({ previous, current: version });
      emit();
    }
  }

  function scheduleReconnect(): void {
    cancelRetryTimer();
    const delayMs = computeBackoffDelayMs(retryAttempt, options.backoff);
    retryAttempt += 1;
    retryCount += 1;
    connectionStatus = 'reconnecting';
    nextRetryAtMs = clock() + delayMs;
    emit();

    retryTimer = scheduler.setTimeout(() => {
      retryTimer = null;
      nextRetryAtMs = null;
      openTransport();
    }, delayMs);
  }

  function handleHttpFailure(
    status: number,
    headers?: Record<string, string>,
  ): void {
    inspectResponseHeaders(headers);
    closeActiveConnection();

    if (isCircuitBreakerStatus(status)) {
      cancelRetryTimer();
      connectionStatus = 'circuit_open';
      circuitBreakerStatus = status;
      if (status === 401) {
        options.onAuthExpired?.({
          status: 401,
          preservedDraft: unsentDraft,
        });
      }
      emit();
      return;
    }

    scheduleReconnect();
  }

  function openTransport(): void {
    if (closed || circuitBreakerStatus !== null || !options.connect) {
      return;
    }
    closeActiveConnection();
    cancelRetryTimer();

    const epoch = connectionEpoch;
    const afterSeq = session.lastSeq;
    const url = buildReconnectUrl(options.url, afterSeq);
    const headers: Record<string, string> = {};
    if (transportKind === 'sse' && afterSeq > 0) {
      headers['Last-Event-ID'] = String(afterSeq);
    }

    connectionStatus = 'connecting';
    emit();

    const sseParser = createSSEParser((frame) => {
      if (epoch !== connectionEpoch || closed) {
        return;
      }
      try {
        const parsed = JSON.parse(frame.data) as Record<string, unknown>;
        const seqFromId =
          frame.id !== undefined && /^\d+$/.test(frame.id)
            ? Number(frame.id)
            : undefined;
        const envelope =
          typeof parsed['type'] === 'string' && 'payload' in parsed
            ? parsed
            : {
                seq: seqFromId ?? 0,
                type: frame.event,
                run_id:
                  typeof parsed['run_id'] === 'string'
                    ? parsed['run_id']
                    : (session.activeRun?.runId ?? ''),
                payload: parsed,
              };
        ingest(envelope);
      } catch {
        rejectedEventCount += 1;
        options.onProtocolWarning?.({
          reason: 'malformed SSE JSON frame',
          raw: frame.data,
        });
        emit();
      }
    });

    activeConn = options.connect({
      url,
      transport: transportKind,
      afterSeq,
      headers,
      onOpen: (meta) => {
        if (epoch !== connectionEpoch || closed) {
          return;
        }
        retryAttempt = 0;
        connectionStatus = 'connected';
        inspectResponseHeaders(meta?.headers);
        emit();
      },
      onEvent: (rawEvent) => {
        if (epoch !== connectionEpoch || closed) {
          return;
        }
        ingest(rawEvent);
      },
      onRawSSEChunk: (chunk) => {
        if (epoch !== connectionEpoch || closed) {
          return;
        }
        sseParser.push(chunk);
      },
      onRawWSMessage: (rawJson) => {
        if (epoch !== connectionEpoch || closed) {
          return;
        }
        try {
          ingest(JSON.parse(rawJson));
        } catch {
          rejectedEventCount += 1;
          options.onProtocolWarning?.({
            reason: 'malformed WebSocket JSON frame',
            raw: rawJson,
          });
          emit();
        }
      },
      onHttpError: (status, _message, respHeaders) => {
        if (epoch !== connectionEpoch || closed) {
          return;
        }
        handleHttpFailure(status, respHeaders);
      },
      onClose: () => {
        if (epoch !== connectionEpoch || closed) {
          return;
        }
        activeConn = null;
        scheduleReconnect();
      },
      onError: () => {
        if (epoch !== connectionEpoch || closed) {
          return;
        }
        closeActiveConnection();
        scheduleReconnect();
      },
    });
  }

  function connect(): void {
    if (circuitBreakerStatus !== null) {
      return;
    }
    closed = false;
    if (!online) {
      connectionStatus = 'offline';
      emit();
      return;
    }
    openTransport();
  }

  function disconnect(): void {
    closed = true;
    cancelRetryTimer();
    cancelFrameTimer();
    pendingDeltas = [];
    closeActiveConnection();
    connectionStatus = 'closed';
    emit();
  }

  function retryNow(): boolean {
    if (closed || circuitBreakerStatus !== null || !online) {
      return false;
    }
    cancelRetryTimer();
    openTransport();
    return true;
  }

  function resetCircuitBreaker(): void {
    circuitBreakerStatus = null;
    retryAttempt = 0;
    if (connectionStatus === 'circuit_open') {
      connectionStatus = 'idle';
    }
    emit();
  }

  function setOnline(nextOnline: boolean): void {
    online = nextOnline;
    if (!online) {
      cancelRetryTimer();
      closeActiveConnection();
      if (!closed && circuitBreakerStatus === null) {
        connectionStatus = 'offline';
        emit();
      }
      return;
    }
    if (!closed && circuitBreakerStatus === null && connectionStatus === 'offline') {
      openTransport();
    }
  }

  function setUnsentDraft(draft: string): void {
    unsentDraft = draft;
    emit();
  }

  function getUnsentDraft(): string {
    return unsentDraft;
  }

  function subscribe(
    listener: (snapshot: StreamClientSnapshot) => void,
  ): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  return {
    connect,
    disconnect,
    retryNow,
    resetCircuitBreaker,
    setOnline,
    setUnsentDraft,
    getUnsentDraft,
    inspectResponseHeaders,
    ingest,
    flushPendingDeltas,
    getSnapshot,
    subscribe,
  };
}
