import { describe, expect, it } from 'vitest';
import {
  CANONICAL_EVENT_TYPES,
  COMPACTION_PHASES,
  CONTROL_EVENT_TYPES,
  CUSTOM_EVENT_PATTERN,
  DELTA_EVENT_TYPES,
  EFFORT_LEVELS,
  MAX_FRAME_BYTES,
  PERMISSION_MODES,
  SNAPSHOT_REASONS,
  STEER_PHASES,
  STREAM_PREVIEW_CAP_BYTES,
  computeHeadroomTokens,
  computeUsageSummary,
  getEffortLimits,
  isCanonicalEventType,
  isCompactionPhase,
  isControlEventType,
  isCustomEventType,
  isDeltaEventType,
  isEffortLevel,
  isGuaranteedDeliveryEventType,
  isPermissionMode,
  isSnapshotReason,
  isSteerPhase,
  isValidWireEventType,
  parseEffort,
  parsePermissionMode,
  sumContextBreakdown,
  validateContextBreakdown,
  validateUsageUpdatePayload,
  validateWireEvent,
  type ContextBreakdown,
  type UsageUpdatePayload,
} from './index.js';

describe('events: canonical 17 wire events & custom extension namespace', () => {
  it('defines exactly 14 control events, 3 delta events, and 17 canonical events', () => {
    expect(CONTROL_EVENT_TYPES).toHaveLength(14);
    expect(DELTA_EVENT_TYPES).toHaveLength(3);
    expect(CANONICAL_EVENT_TYPES).toHaveLength(17);
    expect(MAX_FRAME_BYTES).toBe(65536);
    expect(STREAM_PREVIEW_CAP_BYTES).toBe(65536);

    for (const t of CONTROL_EVENT_TYPES) {
      expect(isControlEventType(t)).toBe(true);
      expect(isDeltaEventType(t)).toBe(false);
      expect(isCanonicalEventType(t)).toBe(true);
      expect(isValidWireEventType(t)).toBe(true);
      expect(isGuaranteedDeliveryEventType(t)).toBe(true);
    }

    for (const t of DELTA_EVENT_TYPES) {
      expect(isControlEventType(t)).toBe(false);
      expect(isDeltaEventType(t)).toBe(true);
      expect(isCanonicalEventType(t)).toBe(true);
      expect(isValidWireEventType(t)).toBe(true);
      expect(isGuaranteedDeliveryEventType(t)).toBe(false);
    }

    expect(isControlEventType(123)).toBe(false);
    expect(isDeltaEventType(null)).toBe(false);
    expect(isCanonicalEventType('unknown.event')).toBe(false);
  });

  it('validates custom.<ns>.<name> regex strictly', () => {
    expect(CUSTOM_EVENT_PATTERN.test('custom.host.audit_mark')).toBe(true);
    expect(isCustomEventType('custom.host.audit_mark')).toBe(true);
    expect(isCustomEventType('custom.a.b')).toBe(true);
    expect(isCustomEventType('custom.ns_1-x.event.v2-beta')).toBe(true);
    expect(isValidWireEventType('custom.host.audit_mark')).toBe(true);
    expect(isGuaranteedDeliveryEventType('custom.host.audit_mark')).toBe(true);

    const invalidCustom = [
      'custom.',
      'custom.onlyns',
      'custom.Host.audit',
      'custom.1bad.name',
      'custom.ns.1bad',
      'custom.ns.BadName',
      'custom.ns.',
      'custom..name',
      `custom.${'a'.repeat(33)}.name`,
      `custom.ns.${'a'.repeat(65)}`,
      'other.ns.name',
      42,
    ];
    for (const bad of invalidCustom) {
      expect(isCustomEventType(bad)).toBe(false);
      expect(isValidWireEventType(bad)).toBe(false);
    }
  });
});

describe('events: lifecycle enums, 7 effort levels + ultraConcurrent, 5 permission modes', () => {
  it('validates snapshot reasons, compaction phases, and steer phases', () => {
    for (const reason of SNAPSHOT_REASONS) {
      expect(isSnapshotReason(reason)).toBe(true);
    }
    expect(isSnapshotReason('other')).toBe(false);
    expect(isSnapshotReason(undefined)).toBe(false);

    for (const phase of COMPACTION_PHASES) {
      expect(isCompactionPhase(phase)).toBe(true);
    }
    expect(isCompactionPhase('running')).toBe(false);

    for (const phase of STEER_PHASES) {
      expect(isSteerPhase(phase)).toBe(true);
    }
    expect(isSteerPhase('dropped')).toBe(false);
  });

  it('supports all 7 effort levels, orthogonal +ultra parsing, and limits', () => {
    expect(EFFORT_LEVELS).toEqual([
      'none',
      'low',
      'medium',
      'high',
      'xhigh',
      'max',
      'ultra',
    ]);

    for (const level of EFFORT_LEVELS) {
      expect(isEffortLevel(level)).toBe(true);
      const base = getEffortLimits(level);
      expect(base.maxTurns).toBeGreaterThan(0);
      expect(base.subagentPool).toBeGreaterThan(0);
    }
    expect(isEffortLevel('super')).toBe(false);

    expect(getEffortLimits('high', false)).toEqual({
      maxTurns: 240,
      maxToolCalls: 400,
      toolConcurrency: 4,
      subagentPool: 4,
    });
    expect(getEffortLimits('high', true)).toEqual({
      maxTurns: 320,
      maxToolCalls: 560,
      toolConcurrency: 6,
      subagentPool: 8,
    });
    expect(getEffortLimits('xhigh', false).subagentPool).toBe(5);
    expect(getEffortLimits('xhigh', true).subagentPool).toBe(8);
    expect(getEffortLimits('max', false).subagentPool).toBe(6);
    expect(getEffortLimits('max', true).subagentPool).toBe(8);
    expect(getEffortLimits('ultra', true).toolConcurrency).toBe(8);

    expect(parseEffort('high')).toEqual({
      ok: true,
      effort: 'high',
      ultraConcurrent: false,
    });
    expect(parseEffort(' XHigh+Ultra ')).toEqual({
      ok: true,
      effort: 'xhigh',
      ultraConcurrent: true,
    });
    expect(parseEffort('   ')).toEqual({
      ok: false,
      error: 'empty effort level',
    });
    expect(parseEffort('extreme+ultra').ok).toBe(false);
  });

  it('supports all 5 permission modes and compatibility aliases', () => {
    expect(PERMISSION_MODES).toEqual([
      'read-only',
      'plan',
      'workspace-write',
      'auto',
      'danger-full-access',
    ]);

    for (const mode of PERMISSION_MODES) {
      expect(isPermissionMode(mode)).toBe(true);
      expect(parsePermissionMode(mode)).toEqual({ ok: true, mode });
    }
    expect(isPermissionMode('admin')).toBe(false);

    expect(parsePermissionMode('readonly')).toEqual({ ok: true, mode: 'read-only' });
    expect(parsePermissionMode('ask')).toEqual({ ok: true, mode: 'read-only' });
    expect(parsePermissionMode('architect')).toEqual({ ok: true, mode: 'plan' });
    expect(parsePermissionMode('code')).toEqual({ ok: true, mode: 'workspace-write' });
    expect(parsePermissionMode('bypassPermissions')).toEqual({
      ok: true,
      mode: 'danger-full-access',
    });
    expect(parsePermissionMode('bypass-permissions')).toEqual({
      ok: true,
      mode: 'danger-full-access',
    });
    expect(parsePermissionMode('unknown').ok).toBe(false);
  });
});

describe('events: ContextBreakdown 5-segment validator & usageSummary', () => {
  const validBreakdown: ContextBreakdown = {
    system_prompt_tokens: 1200,
    tools_schema_tokens: 800,
    history_tokens: 5000,
    tool_outputs_tokens: 2000,
    active_turn_tokens: 1000,
  };

  it('enforces 5-segment non-negative sum === used', () => {
    expect(sumContextBreakdown(validBreakdown)).toBe(10000);
    expect(validateContextBreakdown(validBreakdown, 10000)).toEqual({ ok: true });

    expect(validateContextBreakdown(validBreakdown, -1).ok).toBe(false);
    expect(validateContextBreakdown(null, 0).ok).toBe(false);
    expect(validateContextBreakdown([], 0).ok).toBe(false);
    expect(
      validateContextBreakdown({ ...validBreakdown, history_tokens: -5 }, 10000).ok,
    ).toBe(false);
    expect(
      validateContextBreakdown({ ...validBreakdown, active_turn_tokens: 1.5 }, 10000).ok,
    ).toBe(false);
    expect(validateContextBreakdown(validBreakdown, 9999)).toEqual({
      ok: false,
      error: 'context_breakdown sum (10000) must strictly equal used (9999)',
    });
  });

  it('computes headroom and validates UsageUpdatePayload', () => {
    expect(computeHeadroomTokens(384000, 10000)).toBe(374000);
    expect(computeHeadroomTokens(10000, 12000)).toBe(0);

    const validUsage: UsageUpdatePayload = {
      context_breakdown: validBreakdown,
      used: 10000,
      limit: 20000,
      headroom_tokens: 10000,
      cache_read_tokens: 4000,
      cache_write_tokens: 500,
      cache_hit_ratio: 0.4,
      cache_known: true,
      cost_usd: 0.12,
      cost_known: true,
      estimated: false,
    };

    expect(validateUsageUpdatePayload(validUsage)).toEqual({ ok: true });
    expect(validateUsageUpdatePayload('bad').ok).toBe(false);
    expect(validateUsageUpdatePayload({ ...validUsage, used: -1 }).ok).toBe(false);
    expect(
      validateUsageUpdatePayload({
        ...validUsage,
        context_breakdown: { ...validBreakdown, active_turn_tokens: 0 },
      }).ok,
    ).toBe(false);
    expect(validateUsageUpdatePayload({ ...validUsage, limit: -1 }).ok).toBe(false);
    expect(validateUsageUpdatePayload({ ...validUsage, headroom_tokens: -1 }).ok).toBe(
      false,
    );
    expect(validateUsageUpdatePayload({ ...validUsage, cache_read_tokens: -1 }).ok).toBe(
      false,
    );
    expect(
      validateUsageUpdatePayload({ ...validUsage, cache_write_tokens: -1 }).ok,
    ).toBe(false);

    const summary = computeUsageSummary(validUsage);
    expect(summary.occupancyRatio).toBeCloseTo(0.5);
    expect(summary.isWarning).toBe(false);
    expect(summary.cacheHitPercent).toBeCloseTo(40);
    expect(summary.segments).toHaveLength(5);
    expect(summary.hasPartialHistory).toBe(false);

    const warnSummary = computeUsageSummary({
      ...validUsage,
      used: 17000,
      context_breakdown: { ...validBreakdown, history_tokens: 12000 },
      limit: 20000,
      headroom_tokens: 3000,
      cache_known: false,
      partial_history: true,
    });
    expect(warnSummary.isWarning).toBe(true);
    expect(warnSummary.cacheHitPercent).toBeNull();
    expect(warnSummary.hasPartialHistory).toBe(true);

    const zeroSummary = computeUsageSummary({
      ...validUsage,
      used: 0,
      limit: 0,
      headroom_tokens: 0,
      context_breakdown: {
        system_prompt_tokens: 0,
        tools_schema_tokens: 0,
        history_tokens: 0,
        tool_outputs_tokens: 0,
        active_turn_tokens: 0,
      },
    });
    expect(zeroSummary.occupancyRatio).toBe(0);
    expect(zeroSummary.segments[0]?.percentOfUsed).toBe(0);
    expect(zeroSummary.segments[0]?.percentOfLimit).toBe(0);
  });
});

describe('events: validateWireEvent', () => {
  it('validates canonical and custom wire event envelopes and rejects invalid frames', () => {
    expect(validateWireEvent(null).ok).toBe(false);
    expect(validateWireEvent({ seq: -1, type: 'notice', run_id: 'r1', payload: {} }).ok).toBe(
      false,
    );
    expect(validateWireEvent({ seq: 1, type: 'bogus', run_id: 'r1', payload: {} }).ok).toBe(
      false,
    );
    expect(validateWireEvent({ seq: 1, type: 'notice', run_id: 99, payload: {} }).ok).toBe(
      false,
    );
    expect(validateWireEvent({ seq: 1, type: 'notice', run_id: 'r1', payload: null }).ok).toBe(
      false,
    );

    expect(
      validateWireEvent({
        seq: 1,
        type: 'snapshot',
        run_id: 'r1',
        payload: { reason: 'bad', last_seq: 1 },
      }).ok,
    ).toBe(false);
    expect(
      validateWireEvent({
        seq: 1,
        type: 'snapshot',
        run_id: 'r1',
        payload: { reason: 'initial', last_seq: -1 },
      }).ok,
    ).toBe(false);
    expect(
      validateWireEvent({
        seq: 1,
        type: 'snapshot',
        run_id: 'r1',
        payload: { reason: 'initial', session_id: 's1', last_seq: 1 },
      }).ok,
    ).toBe(true);

    expect(
      validateWireEvent({
        seq: 2,
        type: 'compaction.notice',
        run_id: 'r1',
        payload: { phase: 'invalid' },
      }).ok,
    ).toBe(false);
    expect(
      validateWireEvent({
        seq: 2,
        type: 'compaction.notice',
        run_id: 'r1',
        payload: { phase: 'done' },
      }).ok,
    ).toBe(true);

    expect(
      validateWireEvent({
        seq: 3,
        type: 'steer.event',
        run_id: 'r1',
        payload: { phase: 'nope' },
      }).ok,
    ).toBe(false);
    expect(
      validateWireEvent({
        seq: 3,
        type: 'steer.event',
        run_id: 'r1',
        payload: { phase: 'queued' },
      }).ok,
    ).toBe(true);

    expect(
      validateWireEvent({
        seq: 4,
        type: 'usage.update',
        run_id: 'r1',
        payload: { used: 10 },
      }).ok,
    ).toBe(false);
    expect(
      validateWireEvent({
        seq: 4,
        type: 'usage.update',
        run_id: 'r1',
        payload: {
          used: 5,
          limit: 100,
          headroom_tokens: 95,
          cache_read_tokens: 0,
          cache_write_tokens: 0,
          cache_hit_ratio: 0,
          cache_known: false,
          cost_usd: 0,
          cost_known: false,
          estimated: true,
          context_breakdown: {
            system_prompt_tokens: 1,
            tools_schema_tokens: 1,
            history_tokens: 1,
            tool_outputs_tokens: 1,
            active_turn_tokens: 1,
          },
        },
      }).ok,
    ).toBe(true);

    expect(
      validateWireEvent({
        seq: 5,
        type: 'run.error',
        run_id: 'r1',
        payload: { code: 'ERR', message: 'boom' },
      }).ok,
    ).toBe(false);
    expect(
      validateWireEvent({
        seq: 5,
        type: 'run.error',
        run_id: 'r1',
        payload: {
          code: 'ERR',
          message: 'boom',
          partial_saved: true,
          resumable: true,
        },
      }).ok,
    ).toBe(true);

    expect(
      validateWireEvent({
        seq: 6,
        type: 'custom.host.audit_mark',
        run_id: 'r1',
        payload: { tag: 'reviewed' },
      }).ok,
    ).toBe(true);
  });
});
