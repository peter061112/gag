/**
 * Canonical 17 wire event contracts, custom extension namespace validation,
 * 5-segment context breakdown validation, effort levels, and permission modes.
 *
 * Pure TypeScript ESM with zero DOM, React, or runtime dependencies.
 */

export const MAX_FRAME_BYTES = 64 * 1024;
export const STREAM_PREVIEW_CAP_BYTES = 64 * 1024;
export const USAGE_WARNING_RATIO = 0.85;

export const CONTROL_EVENT_TYPES = [
  'snapshot',
  'run.start',
  'step.update',
  'subagent.update',
  'task.sync',
  'artifact.upsert',
  'usage.update',
  'compaction.notice',
  'notice',
  'ask_user.request',
  'approval.request',
  'steer.event',
  'run.done',
  'run.error',
] as const;

export const DELTA_EVENT_TYPES = [
  'think.delta',
  'content.delta',
  'tool.output.delta',
] as const;

export const CANONICAL_EVENT_TYPES = [
  ...CONTROL_EVENT_TYPES,
  ...DELTA_EVENT_TYPES,
] as const;

export type ControlEventType = (typeof CONTROL_EVENT_TYPES)[number];
export type DeltaEventType = (typeof DELTA_EVENT_TYPES)[number];
export type CanonicalEventType = (typeof CANONICAL_EVENT_TYPES)[number];
export type CustomEventType = `custom.${string}.${string}`;
export type WireEventType = CanonicalEventType | CustomEventType;

export const CUSTOM_EVENT_PATTERN =
  /^custom\.[a-z][a-z0-9_-]{0,31}\.[a-z][a-z0-9_.-]{0,63}$/;

const CONTROL_EVENT_SET: ReadonlySet<string> = new Set<string>(CONTROL_EVENT_TYPES);
const DELTA_EVENT_SET: ReadonlySet<string> = new Set<string>(DELTA_EVENT_TYPES);

export function isControlEventType(value: unknown): value is ControlEventType {
  return typeof value === 'string' && CONTROL_EVENT_SET.has(value);
}

export function isDeltaEventType(value: unknown): value is DeltaEventType {
  return typeof value === 'string' && DELTA_EVENT_SET.has(value);
}

export function isCanonicalEventType(value: unknown): value is CanonicalEventType {
  return isControlEventType(value) || isDeltaEventType(value);
}

export function isCustomEventType(value: unknown): value is CustomEventType {
  return typeof value === 'string' && CUSTOM_EVENT_PATTERN.test(value);
}

export function isValidWireEventType(value: unknown): value is WireEventType {
  return isCanonicalEventType(value) || isCustomEventType(value);
}

export function isGuaranteedDeliveryEventType(
  value: unknown,
): value is ControlEventType | CustomEventType {
  return isControlEventType(value) || isCustomEventType(value);
}

// ---------------------------------------------------------------------------
// Lifecycle & Control Enumerations
// ---------------------------------------------------------------------------

export const SNAPSHOT_REASONS = [
  'initial',
  'ring_overflow',
  'bridge_resync',
] as const;
export type SnapshotReason = (typeof SNAPSHOT_REASONS)[number];

const SNAPSHOT_REASON_SET: ReadonlySet<string> = new Set<string>(SNAPSHOT_REASONS);

export function isSnapshotReason(value: unknown): value is SnapshotReason {
  return typeof value === 'string' && SNAPSHOT_REASON_SET.has(value);
}

export const COMPACTION_PHASES = ['start', 'done', 'failed'] as const;
export type CompactionPhase = (typeof COMPACTION_PHASES)[number];

const COMPACTION_PHASE_SET: ReadonlySet<string> = new Set<string>(COMPACTION_PHASES);

export function isCompactionPhase(value: unknown): value is CompactionPhase {
  return typeof value === 'string' && COMPACTION_PHASE_SET.has(value);
}

export const STEER_PHASES = ['ack', 'injected', 'queued'] as const;
export type SteerPhase = (typeof STEER_PHASES)[number];

const STEER_PHASE_SET: ReadonlySet<string> = new Set<string>(STEER_PHASES);

export function isSteerPhase(value: unknown): value is SteerPhase {
  return typeof value === 'string' && STEER_PHASE_SET.has(value);
}

// ---------------------------------------------------------------------------
// 7-Tier Effort Level + Orthogonal ultraConcurrent Modifier
// ---------------------------------------------------------------------------

export const EFFORT_LEVELS = [
  'none',
  'low',
  'medium',
  'high',
  'xhigh',
  'max',
  'ultra',
] as const;
export type EffortLevel = (typeof EFFORT_LEVELS)[number];

const EFFORT_LEVEL_SET: ReadonlySet<string> = new Set<string>(EFFORT_LEVELS);

export interface EffortSelection {
  effort: EffortLevel;
  ultraConcurrent: boolean;
}

export interface EffortLimits {
  maxTurns: number;
  maxToolCalls: number;
  toolConcurrency: number;
  subagentPool: number;
}

export function isEffortLevel(value: unknown): value is EffortLevel {
  return typeof value === 'string' && EFFORT_LEVEL_SET.has(value);
}

export function getEffortLimits(
  effort: EffortLevel,
  ultraConcurrent = false,
): EffortLimits {
  switch (effort) {
    case 'none':
      return { maxTurns: 60, maxToolCalls: 96, toolConcurrency: 2, subagentPool: 1 };
    case 'low':
      return { maxTurns: 100, maxToolCalls: 160, toolConcurrency: 3, subagentPool: 2 };
    case 'medium':
      return { maxTurns: 180, maxToolCalls: 280, toolConcurrency: 4, subagentPool: 3 };
    case 'high':
      return ultraConcurrent
        ? { maxTurns: 320, maxToolCalls: 560, toolConcurrency: 6, subagentPool: 8 }
        : { maxTurns: 240, maxToolCalls: 400, toolConcurrency: 4, subagentPool: 4 };
    case 'xhigh':
      return ultraConcurrent
        ? { maxTurns: 360, maxToolCalls: 640, toolConcurrency: 6, subagentPool: 8 }
        : { maxTurns: 280, maxToolCalls: 480, toolConcurrency: 4, subagentPool: 5 };
    case 'max':
      return ultraConcurrent
        ? { maxTurns: 400, maxToolCalls: 720, toolConcurrency: 6, subagentPool: 8 }
        : { maxTurns: 320, maxToolCalls: 560, toolConcurrency: 4, subagentPool: 6 };
    case 'ultra':
      return { maxTurns: 500, maxToolCalls: 900, toolConcurrency: 8, subagentPool: 8 };
  }
}

export type ParseEffortResult =
  | { ok: true; effort: EffortLevel; ultraConcurrent: boolean }
  | { ok: false; error: string };

export function parseEffort(raw: string): ParseEffortResult {
  let normalized = raw.trim().toLowerCase();
  if (normalized.length === 0) {
    return { ok: false, error: 'empty effort level' };
  }
  let ultraConcurrent = false;
  if (normalized.endsWith('+ultra')) {
    ultraConcurrent = true;
    normalized = normalized.slice(0, -'+ultra'.length);
  }
  if (!isEffortLevel(normalized)) {
    return { ok: false, error: `unknown effort level: ${raw}` };
  }
  return { ok: true, effort: normalized, ultraConcurrent };
}

// ---------------------------------------------------------------------------
// 5-State Permission Governance Mode
// ---------------------------------------------------------------------------

export const PERMISSION_MODES = [
  'read-only',
  'plan',
  'workspace-write',
  'auto',
  'danger-full-access',
] as const;
export type PermissionMode = (typeof PERMISSION_MODES)[number];

const PERMISSION_MODE_SET: ReadonlySet<string> = new Set<string>(PERMISSION_MODES);

export function isPermissionMode(value: unknown): value is PermissionMode {
  return typeof value === 'string' && PERMISSION_MODE_SET.has(value);
}

export type ParsePermissionModeResult =
  | { ok: true; mode: PermissionMode }
  | { ok: false; error: string };

export function parsePermissionMode(raw: string): ParsePermissionModeResult {
  const normalized = raw.trim().toLowerCase();
  switch (normalized) {
    case 'read-only':
    case 'readonly':
    case 'ask':
      return { ok: true, mode: 'read-only' };
    case 'plan':
    case 'architect':
      return { ok: true, mode: 'plan' };
    case 'workspace-write':
    case 'code':
      return { ok: true, mode: 'workspace-write' };
    case 'auto':
      return { ok: true, mode: 'auto' };
    case 'danger-full-access':
    case 'bypasspermissions':
    case 'bypass-permissions':
      return { ok: true, mode: 'danger-full-access' };
    default:
      return { ok: false, error: `unknown permission mode: ${raw}` };
  }
}

// ---------------------------------------------------------------------------
// Context Breakdown (5 Mutually Exclusive Segments, sum === used) & Usage
// ---------------------------------------------------------------------------

export interface ContextBreakdown {
  system_prompt_tokens: number;
  tools_schema_tokens: number;
  history_tokens: number;
  tool_outputs_tokens: number;
  active_turn_tokens: number;
}

export const CONTEXT_BREAKDOWN_KEYS = [
  'system_prompt_tokens',
  'tools_schema_tokens',
  'history_tokens',
  'tool_outputs_tokens',
  'active_turn_tokens',
] as const;

export type ContextBreakdownKey = (typeof CONTEXT_BREAKDOWN_KEYS)[number];

export type ValidationResult =
  | { ok: true }
  | { ok: false; error: string };

function isNonNegativeSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function sumContextBreakdown(breakdown: ContextBreakdown): number {
  return (
    breakdown.system_prompt_tokens +
    breakdown.tools_schema_tokens +
    breakdown.history_tokens +
    breakdown.tool_outputs_tokens +
    breakdown.active_turn_tokens
  );
}

export function validateContextBreakdown(
  breakdown: unknown,
  used: number,
): ValidationResult {
  if (!isNonNegativeSafeInt(used)) {
    return { ok: false, error: 'used tokens must be a non-negative safe integer' };
  }
  if (!isRecord(breakdown)) {
    return { ok: false, error: 'context_breakdown must be an object' };
  }
  for (const key of CONTEXT_BREAKDOWN_KEYS) {
    if (!isNonNegativeSafeInt(breakdown[key])) {
      return {
        ok: false,
        error: `context_breakdown.${key} must be a non-negative safe integer`,
      };
    }
  }
  const typed = breakdown as unknown as ContextBreakdown;
  const sum = sumContextBreakdown(typed);
  if (sum !== used) {
    return {
      ok: false,
      error: `context_breakdown sum (${sum}) must strictly equal used (${used})`,
    };
  }
  return { ok: true };
}

export function computeHeadroomTokens(limit: number, used: number): number {
  if (limit <= used) {
    return 0;
  }
  return limit - used;
}

export interface UsageUpdatePayload {
  context_breakdown: ContextBreakdown;
  used: number;
  limit: number;
  headroom_tokens: number;
  physical_limit?: number;
  compact_threshold?: number;
  input_tokens?: number;
  output_tokens?: number;
  reasoning_tokens?: number;
  total_tokens?: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  cache_hit_ratio: number;
  cache_known: boolean;
  cost_usd: number;
  cost_known: boolean;
  estimated: boolean;
  currency?: string;
  model?: string;
  duration_ms?: number;
  partial_history?: boolean;
}

export function validateUsageUpdatePayload(payload: unknown): ValidationResult {
  if (!isRecord(payload)) {
    return { ok: false, error: 'usage.update payload must be an object' };
  }
  if (!isNonNegativeSafeInt(payload['used'])) {
    return { ok: false, error: 'usage.update used must be a non-negative safe integer' };
  }
  const breakdownCheck = validateContextBreakdown(
    payload['context_breakdown'],
    payload['used'],
  );
  if (!breakdownCheck.ok) {
    return breakdownCheck;
  }
  if (!isNonNegativeSafeInt(payload['limit'])) {
    return { ok: false, error: 'usage.update limit must be a non-negative safe integer' };
  }
  if (!isNonNegativeSafeInt(payload['headroom_tokens'])) {
    return {
      ok: false,
      error: 'usage.update headroom_tokens must be a non-negative safe integer',
    };
  }
  if (
    !isNonNegativeSafeInt(payload['cache_read_tokens']) ||
    !isNonNegativeSafeInt(payload['cache_write_tokens'])
  ) {
    return {
      ok: false,
      error: 'usage.update cache token counts must be non-negative safe integers',
    };
  }
  return { ok: true };
}

export interface UsageSegmentSummary {
  key: ContextBreakdownKey;
  tokens: number;
  percentOfUsed: number;
  percentOfLimit: number;
}

export interface UsageSummary {
  used: number;
  limit: number;
  headroomTokens: number;
  occupancyRatio: number;
  occupancyPercent: number;
  isWarning: boolean;
  cacheHitPercent: number | null;
  segments: UsageSegmentSummary[];
  hasPartialHistory: boolean;
}

export function computeUsageSummary(usage: UsageUpdatePayload): UsageSummary {
  const ratio = usage.limit > 0 ? usage.used / usage.limit : 0;
  const clampedRatio = Math.max(0, ratio);
  const headroomTokens = computeHeadroomTokens(usage.limit, usage.used);
  const segments: UsageSegmentSummary[] = CONTEXT_BREAKDOWN_KEYS.map((key) => {
    const tokens = usage.context_breakdown[key];
    return {
      key,
      tokens,
      percentOfUsed: usage.used > 0 ? (tokens / usage.used) * 100 : 0,
      percentOfLimit: usage.limit > 0 ? (tokens / usage.limit) * 100 : 0,
    };
  });
  const cacheHitPercent = usage.cache_known
    ? Math.max(0, Math.min(100, usage.cache_hit_ratio * 100))
    : null;

  return {
    used: usage.used,
    limit: usage.limit,
    headroomTokens,
    occupancyRatio: clampedRatio,
    occupancyPercent: clampedRatio * 100,
    isWarning: clampedRatio >= USAGE_WARNING_RATIO,
    cacheHitPercent,
    segments,
    hasPartialHistory: Boolean(usage.partial_history),
  };
}

// ---------------------------------------------------------------------------
// All 17 Canonical Wire Event Payloads & Envelope
// ---------------------------------------------------------------------------

export interface RunStartPayload {
  session_id: string;
  title: string;
  workspace_dir: string;
  run_id: string;
  model: string;
  effort?: EffortLevel;
  ultra_concurrent?: boolean;
  permission_mode?: PermissionMode;
  started_at?: string;
}

export interface ThinkDeltaPayload {
  delta: string;
  index?: number;
}

export interface ContentDeltaPayload {
  delta: string;
  index?: number;
}

export interface ArtifactRef {
  id?: string;
  url: string;
  sha256: string;
  size_bytes: number;
  mime_type: string;
}

export interface ToolOutputDeltaPayload {
  tool_call_id: string;
  stream: string;
  chunk?: string;
  chunk_index: number;
  eof: boolean;
  artifact_ref?: ArtifactRef;
}

export interface SourceRef {
  title?: string;
  url: string;
  snippet?: string;
  mime_type?: string;
}

export interface CapabilityChange {
  activated?: string[];
  deactivated?: string[];
  active?: string[];
}

export interface ArtifactUpsertPayload {
  id: string;
  kind: string;
  title?: string;
  mime_type?: string;
  url?: string;
  sha256?: string;
  size_bytes?: number;
  metadata?: Record<string, unknown>;
}

export interface ArtifactsUpdate {
  added?: ArtifactUpsertPayload[];
  updated?: ArtifactUpsertPayload[];
  removed?: string[];
}

export interface TreeUpdate {
  session_id?: string;
  head_entry_id?: string;
  branch_name?: string;
  parent_entry_id?: string;
  entry_id?: string;
}

export interface SessionMetaUpdate {
  session_id?: string;
  title?: string;
  pinned?: boolean;
  archived?: boolean;
  sort_order?: number;
  is_public?: boolean;
  taxonomy?: string[];
  intent?: string;
  visibility?: string;
}

export interface StepUpdatePayload {
  step_id?: string;
  tool_call_id?: string;
  tool_name?: string;
  phase?: string;
  status?: string;
  args_summary?: string;
  result_summary?: string;
  duration_ms?: number;
  error?: string;
  capability_changed?: CapabilityChange;
  sources?: SourceRef[];
  artifacts_update?: ArtifactsUpdate;
  tree_update?: TreeUpdate;
  session_meta_update?: SessionMetaUpdate;
}

export interface SubagentUpdatePayload {
  subagent_id: string;
  parent_agent_id?: string;
  name?: string;
  role?: string;
  isolation: string;
  isolation_backend?: string;
  status: string;
  step_count?: number;
  last_activity?: string;
  duration_ms?: number;
  cache_hit_ratio?: number;
  summary?: string;
  error?: string;
}

export interface TaskItem {
  id: string;
  title: string;
  status: string;
  note?: string;
}

export interface TaskSyncPayload {
  tasks: TaskItem[];
  revision?: number;
}

export interface CompactionNoticePayload {
  phase: CompactionPhase;
  stage?: string;
  tokens_before?: number;
  tokens_after?: number;
  tokens_saved?: number;
  focus?: string;
  error?: string;
}

export interface NoticePayload {
  level: string;
  code?: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface AskUserOption {
  id: string;
  label: string;
  description?: string;
  recommended?: boolean;
}

export interface AskUserQuestion {
  id: string;
  prompt: string;
  multi_select?: boolean;
  allow_other?: boolean;
  options: AskUserOption[];
}

export interface AskUserRequestPayload {
  request_id: string;
  title?: string;
  questions: AskUserQuestion[];
  expires_at?: string;
}

export interface ApprovalItem {
  id: string;
  resource?: string;
  action: string;
  scope?: string;
  risk_level?: string;
  summary?: string;
}

export interface ApprovalRequestPayload {
  request_id: string;
  tool_call_id?: string;
  tool_name?: string;
  reason?: string;
  risk_level?: string;
  taint_sources?: string[];
  items?: ApprovalItem[];
  ttl_seconds?: number;
  expires_at?: string;
}

export interface SteerEventPayload {
  phase: SteerPhase;
  message_ids?: string[];
  summary?: string;
}

export interface RunDonePayload {
  run_id: string;
  session_id: string;
  stop_reason: string;
  leaf_entry_id?: string;
  turns_used?: number;
  tools_used?: number;
  duration_ms?: number;
  guard_exhausted?: boolean;
  usage?: UsageUpdatePayload;
}

export interface RunErrorPayload {
  code: string;
  message: string;
  partial_saved: boolean;
  resumable: boolean;
  leaf_entry_id?: string;
  details?: Record<string, unknown>;
}

export interface SnapshotPayload {
  reason: SnapshotReason;
  session_id: string;
  run_id?: string;
  last_seq: number;
  status?: string;
  title?: string;
  workspace_dir?: string;
  head_entry_id?: string;
  content_rev?: number;
  tasks?: TaskItem[];
  subagents?: SubagentUpdatePayload[];
  artifacts?: ArtifactUpsertPayload[];
  active_capabilities?: string[];
  usage?: UsageUpdatePayload;
  state?: unknown;
}

export type CustomEventPayload = Record<string, unknown>;

export interface WireEventPayloadMap {
  snapshot: SnapshotPayload;
  'run.start': RunStartPayload;
  'think.delta': ThinkDeltaPayload;
  'content.delta': ContentDeltaPayload;
  'tool.output.delta': ToolOutputDeltaPayload;
  'step.update': StepUpdatePayload;
  'subagent.update': SubagentUpdatePayload;
  'task.sync': TaskSyncPayload;
  'artifact.upsert': ArtifactUpsertPayload;
  'usage.update': UsageUpdatePayload;
  'compaction.notice': CompactionNoticePayload;
  notice: NoticePayload;
  'ask_user.request': AskUserRequestPayload;
  'approval.request': ApprovalRequestPayload;
  'steer.event': SteerEventPayload;
  'run.done': RunDonePayload;
  'run.error': RunErrorPayload;
}

export interface WireEventEnvelope<T extends WireEventType = WireEventType> {
  seq: number;
  type: T;
  run_id: string;
  trace_id?: string;
  ts?: string;
  payload: T extends CanonicalEventType
    ? WireEventPayloadMap[T]
    : CustomEventPayload;
}

export type WireEventValidationResult =
  | { ok: true; event: WireEventEnvelope }
  | { ok: false; error: string };

export function validateWireEvent(raw: unknown): WireEventValidationResult {
  if (!isRecord(raw)) {
    return { ok: false, error: 'wire event must be an object' };
  }
  const seq = raw['seq'];
  if (!isNonNegativeSafeInt(seq)) {
    return { ok: false, error: 'wire event seq must be a non-negative safe integer' };
  }
  const type = raw['type'];
  if (!isValidWireEventType(type)) {
    return { ok: false, error: `invalid wire event type: ${String(type)}` };
  }
  const runId = raw['run_id'];
  if (typeof runId !== 'string') {
    return { ok: false, error: 'wire event run_id must be a string' };
  }
  const payload = raw['payload'];
  if (!isRecord(payload)) {
    return { ok: false, error: 'wire event payload must be an object' };
  }

  if (type === 'snapshot') {
    if (!isSnapshotReason(payload['reason'])) {
      return { ok: false, error: 'snapshot payload requires a valid reason' };
    }
    if (!isNonNegativeSafeInt(payload['last_seq'])) {
      return { ok: false, error: 'snapshot payload last_seq must be a non-negative safe integer' };
    }
  } else if (type === 'compaction.notice') {
    if (!isCompactionPhase(payload['phase'])) {
      return { ok: false, error: 'compaction.notice payload requires a valid phase' };
    }
  } else if (type === 'steer.event') {
    if (!isSteerPhase(payload['phase'])) {
      return { ok: false, error: 'steer.event payload requires a valid phase' };
    }
  } else if (type === 'usage.update') {
    const usageCheck = validateUsageUpdatePayload(payload);
    if (!usageCheck.ok) {
      return { ok: false, error: usageCheck.error };
    }
  } else if (type === 'run.error') {
    if (
      typeof payload['code'] !== 'string' ||
      typeof payload['message'] !== 'string' ||
      typeof payload['partial_saved'] !== 'boolean' ||
      typeof payload['resumable'] !== 'boolean'
    ) {
      return {
        ok: false,
        error: 'run.error payload requires code, message, partial_saved, and resumable',
      };
    }
  }

  return { ok: true, event: raw as unknown as WireEventEnvelope };
}
