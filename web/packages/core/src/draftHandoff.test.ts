import { describe, expect, it } from 'vitest';
import {
  DEFAULT_DRAFT_HANDOFF_TTL_MS,
  createBranchDraftStore,
  createDraftHandoffStore,
} from './draftHandoff.js';

describe('draftHandoff: pure in-memory owner-verified consume-once 30s TTL handoff', () => {
  it('enforces owner verification, consume-once semantics, defensive cloning, and 30s TTL', () => {
    let now = 10_000;
    const store = createDraftHandoffStore({ now: () => now });
    expect(store.ttlMs).toBe(DEFAULT_DRAFT_HANDOFF_TTL_MS);

    expect(() => store.put({ owner: '   ', text: 'hello' })).toThrow(
      'draftHandoff owner must be a non-empty string',
    );

    const attachments = [{ id: 'a1', name: 'log.txt', sizeBytes: 128 }];
    const context = { entityId: 'svc-1' };
    const metadata = { source: 'ask-bar' };
    const ticket = store.put({
      owner: 'user-alice',
      text: 'Investigate latency spike',
      attachments,
      context,
      metadata,
    });
    expect(ticket.owner).toBe('user-alice');
    expect(ticket.expiresAtMs).toBe(40_000);
    expect(store.size()).toBe(1);

    // Mutating caller objects after put must not mutate stored payload.
    attachments[0]!.name = 'mutated.txt';
    context.entityId = 'mutated';

    // Wrong owner returns null and does not consume the rightful owner's draft.
    expect(store.consume(ticket.id, 'user-bob')).toBeNull();
    expect(store.size()).toBe(1);

    // Unknown id returns null.
    expect(store.consume('missing-id', 'user-alice')).toBeNull();

    // Rightful owner before TTL consumes once.
    now = 39_999;
    const consumed = store.consume(ticket.id, ' user-alice ');
    expect(consumed).not.toBeNull();
    expect(consumed?.text).toBe('Investigate latency spike');
    expect(consumed?.attachments).toEqual([
      { id: 'a1', name: 'log.txt', sizeBytes: 128 },
    ]);
    expect(consumed?.context).toEqual({ entityId: 'svc-1' });
    expect(consumed?.metadata).toEqual({ source: 'ask-bar' });

    // Second consume returns null (consume-once).
    expect(store.consume(ticket.id, 'user-alice')).toBeNull();
    expect(store.size()).toBe(0);
  });

  it('expires drafts at >= 30s TTL and supports revoke, purgeExpired, and clear', () => {
    let now = 50_000;
    const store = createDraftHandoffStore({
      now: () => now,
      idGenerator: () => 'fixed-id-1',
    });

    const t1 = store.put({ owner: 'alice', text: 'expiring draft' });
    expect(t1.id).toBe('fixed-id-1');

    // Exactly at TTL boundary (50_000 + 30_000 = 80_000) -> expired.
    now = 80_000;
    expect(store.consume(t1.id, 'alice')).toBeNull();

    // Purge multiple expired entries and test revoke & clear.
    let seq = 0;
    const store2 = createDraftHandoffStore({
      ttlMs: 1000,
      now: () => now,
      idGenerator: () => `id-${++seq}`,
    });
    const d1 = store2.put({ owner: 'alice', text: 'one' });
    const d2 = store2.put({ owner: 'bob', text: 'two' });

    expect(store2.revoke(d1.id, 'bob')).toBe(false);
    expect(store2.revoke('unknown', 'alice')).toBe(false);
    expect(store2.revoke(d1.id, 'alice')).toBe(true);
    expect(store2.size()).toBe(1);

    now += 1500;
    expect(store2.purgeExpired()).toBe(1);
    expect(store2.consume(d2.id, 'bob')).toBeNull();

    store2.put({ owner: 'alice', text: 'three' });
    store2.clear();
    expect(store2.size()).toBe(0);

    // Default options work cleanly without custom clock/idGenerator.
    const defaultStore = createDraftHandoffStore();
    const dt = defaultStore.put({ owner: 'carol', text: 'hi' });
    expect(defaultStore.consume(dt.id, 'carol')?.text).toBe('hi');
  });

  it('isolates drafts per (session_id, branch_head_id) in BranchDraftStore', () => {
    const branchStore = createBranchDraftStore();
    expect(branchStore.get('s1', 'b1')).toBe('');

    branchStore.set('s1', 'b1', 'draft on branch A');
    branchStore.set('s1', 'b2', 'draft on branch B');
    branchStore.set('s2', 'b1', 'draft on session 2');

    expect(branchStore.get('s1', 'b1')).toBe('draft on branch A');
    expect(branchStore.get('s1', 'b2')).toBe('draft on branch B');

    // Setting empty clears the draft entry.
    branchStore.set('s1', 'b1', '');
    expect(branchStore.get('s1', 'b1')).toBe('');
    expect(branchStore.delete('s1', 'b1')).toBe(false);

    branchStore.set('s1', 'b1', 'restored A');
    expect(branchStore.delete('s1', 'b1')).toBe(true);
    expect(branchStore.clearSession('s1')).toBe(1);
    expect(branchStore.get('s1', 'b2')).toBe('');
    expect(branchStore.get('s2', 'b1')).toBe('draft on session 2');

    branchStore.clear();
    expect(branchStore.get('s2', 'b1')).toBe('');
  });
});
