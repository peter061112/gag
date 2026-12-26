import { describe, expect, it, vi } from 'vitest';
import {
  CORE_TAB_SYNC_EVENT_TYPES,
  EXTENDED_TAB_SYNC_EVENT_TYPES,
  TAB_SYNC_EVENT_TYPES,
  createTabSync,
  isTabSyncEventType,
  type BroadcastChannelLike,
  type StorageEventLike,
  type StorageEventTargetLike,
  type StorageLike,
  type TabSyncEnvelope,
} from './tabSync.js';

function createMockBroadcastHub() {
  const channels = new Map<string, Set<BroadcastChannelLike>>();
  return {
    create(name: string): BroadcastChannelLike {
      let group = channels.get(name);
      if (!group) {
        group = new Set();
        channels.set(name, group);
      }
      const ch: BroadcastChannelLike = {
        onmessage: null,
        postMessage(message: unknown) {
          for (const peer of group!) {
            // Simulate browser BroadcastChannel delivering cloned payloads to peers.
            peer.onmessage?.({ data: JSON.parse(JSON.stringify(message)) });
          }
        },
        close() {
          group!.delete(ch);
        },
      };
      group.add(ch);
      return ch;
    },
  };
}

function createMockStorageHub() {
  const listeners = new Map<
    string,
    Set<(event: StorageEventLike) => void>
  >();
  const data = new Map<string, string>();

  function makeTabBinding(tabName: string): {
    storage: StorageLike;
    target: StorageEventTargetLike;
  } {
    const tabListeners = new Set<(event: StorageEventLike) => void>();
    listeners.set(tabName, tabListeners);

    const dispatchToPeers = (event: StorageEventLike) => {
      for (const [peerName, peerListeners] of listeners) {
        if (peerName === tabName) {
          continue;
        }
        for (const fn of peerListeners) {
          fn(event);
        }
      }
    };

    const storage: StorageLike = {
      setItem(key: string, value: string) {
        data.set(key, value);
        dispatchToPeers({ key, newValue: value });
      },
      removeItem(key: string) {
        data.delete(key);
        dispatchToPeers({ key, newValue: null });
      },
    };

    const target: StorageEventTargetLike = {
      addEventListener(_type, listener) {
        tabListeners.add(listener);
      },
      removeEventListener(_type, listener) {
        tabListeners.delete(listener);
      },
    };

    return { storage, target };
  }

  return { makeTabBinding, data };
}

describe('tabSync: BroadcastChannel sync, storage fallback, dedup, and stream teardown', () => {
  it('syncs all 6 core event kinds across tabs via BroadcastChannel and filters self/duplicates', () => {
    expect(CORE_TAB_SYNC_EVENT_TYPES).toEqual([
      'session.created',
      'session.deleted',
      'session.updated',
      'session.archived',
      'branch.switched',
      'auth.changed',
    ]);
    expect(TAB_SYNC_EVENT_TYPES).toHaveLength(
      CORE_TAB_SYNC_EVENT_TYPES.length + EXTENDED_TAB_SYNC_EVENT_TYPES.length,
    );
    expect(isTabSyncEventType('session.created')).toBe(true);
    expect(isTabSyncEventType('unknown.evt')).toBe(false);

    const hub = createMockBroadcastHub();
    let now = 1000;
    const tabA = createTabSync({
      namespace: 'app',
      tabId: 'tab-a',
      now: () => now,
      createBroadcastChannel: (name) => hub.create(name),
    });
    const tabB = createTabSync({
      namespace: 'app',
      tabId: 'tab-b',
      now: () => now,
      createBroadcastChannel: (name) => hub.create(name),
    });

    expect(tabA.transportMode).toBe('broadcast_channel');
    expect(tabA.channelName).toBe('app:tab-sync');

    const receivedA: TabSyncEnvelope[] = [];
    const receivedB: TabSyncEnvelope[] = [];
    const unsubA = tabA.subscribe((e) => receivedA.push(e));
    const unsubB = tabB.subscribe((e) => receivedB.push(e));

    const env1 = tabA.publish('session.created', { session_id: 's1', title: 'New' });
    tabA.publish('session.updated', { session_id: 's1', title: 'Renamed' });
    tabA.publish('session.archived', { session_id: 's1', archived: true });
    tabA.publish('branch.switched', { session_id: 's1', branch_head_id: 'e-9' });
    tabA.publish('auth.changed', { authenticated: false, reason: 'expired' });
    tabA.publish('session.deleted', { session_id: 's1', share_revoked: true });

    // Self messages strictly filtered out; peer receives all 6 in exact order.
    expect(receivedA).toHaveLength(0);
    expect(receivedB.map((e) => e.type)).toEqual([
      'session.created',
      'session.updated',
      'session.archived',
      'branch.switched',
      'auth.changed',
      'session.deleted',
    ]);

    // Replaying an older/duplicate (sender_tab_id, seq) or malformed message is ignored.
    const rawChannel = hub.create('app:tab-sync');
    rawChannel.postMessage(env1);
    rawChannel.postMessage(null);
    rawChannel.postMessage({ version: 2 });
    rawChannel.close();
    expect(receivedB).toHaveLength(6);

    unsubA();
    unsubB();
    tabA.close();
    tabA.close(); // idempotent close
    // Publishing after close returns envelope without broadcasting.
    tabA.publish('session.created', { session_id: 's2' });
    tabB.close();
  });

  it('automatically falls back to window.storage when BroadcastChannel is unavailable or throws', () => {
    const storageHub = createMockStorageHub();
    const bindA = storageHub.makeTabBinding('A');
    const bindB = storageHub.makeTabBinding('B');

    const tabA = createTabSync({
      tabId: 'tab-a',
      createBroadcastChannel: () => {
        throw new Error('BroadcastChannel blocked');
      },
      storage: bindA.storage,
      storageEventTarget: bindA.target,
    });
    const tabB = createTabSync({
      tabId: 'tab-b',
      disableBroadcastChannel: true,
      storage: bindB.storage,
      storageEventTarget: bindB.target,
    });

    expect(tabA.transportMode).toBe('storage');
    expect(tabB.transportMode).toBe('storage');

    const receivedB: TabSyncEnvelope[] = [];
    tabB.subscribe((e) => receivedB.push(e));

    tabA.publish('session.renamed', { session_id: 's1', title: 'Updated' });

    // Storage key is immediately removed after write (ephemeral event key).
    expect(storageHub.data.size).toBe(0);
    expect(receivedB).toHaveLength(1);
    expect(receivedB[0]?.type).toBe('session.renamed');

    // Unrelated storage key, null newValue, and malformed JSON are safely ignored.
    bindA.storage.setItem('unrelated-key', '{}');
    bindA.storage.setItem('gag:tab-sync:event', '{bad-json');
    expect(receivedB).toHaveLength(1);

    // Storage quota error during publish does not throw.
    const failingTab = createTabSync({
      tabId: 'tab-err',
      disableBroadcastChannel: true,
      storage: {
        setItem() {
          throw new Error('QuotaExceeded');
        },
        removeItem() {},
      },
      storageEventTarget: bindA.target,
    });
    expect(() =>
      failingTab.publish('session.restored', { session_id: 's1' }),
    ).not.toThrow();

    failingTab.close();
    tabA.close();
    tabB.close();
  });

  it('immediately tears down active stream when another tab deletes the active session', () => {
    const hub = createMockBroadcastHub();
    const tabA = createTabSync({
      tabId: 'tab-a',
      createBroadcastChannel: (name) => hub.create(name),
    });
    const tabB = createTabSync({
      tabId: 'tab-b',
      createBroadcastChannel: (name) => hub.create(name),
    });

    let activeSessionId: string | null = 'sess-active';
    const mockStream = { disconnect: vi.fn() };
    const onDeleted = vi.fn();

    const detach = tabB.attachStreamClient(
      mockStream,
      () => activeSessionId,
      onDeleted,
    );

    // Deleting a different session must NOT tear down the active stream.
    tabA.publish('session.deleted', { session_id: 'sess-other' });
    expect(mockStream.disconnect).not.toHaveBeenCalled();

    // Deleting the active session IMMEDIATELY disconnects the stream!
    tabA.publish('session.deleted', { session_id: 'sess-active' });
    expect(mockStream.disconnect).toHaveBeenCalledTimes(1);
    expect(onDeleted).toHaveBeenCalledTimes(1);

    // Non-matching event types do not fire typed `.on()` listeners.
    tabA.publish('session.created', { session_id: 'sess-new' });
    expect(mockStream.disconnect).toHaveBeenCalledTimes(1);

    // Detaching stops further notifications.
    activeSessionId = 'sess-next';
    detach();
    tabA.publish('session.deleted', { session_id: 'sess-next' });
    expect(mockStream.disconnect).toHaveBeenCalledTimes(1);

    tabA.close();
    tabB.close();
  });

  it('degrades cleanly to noop when neither BroadcastChannel nor storage exists, and detects globals safely', () => {
    const g = globalThis as Record<string, unknown>;
    const origBC = g['BroadcastChannel'];
    const origLS = g['localStorage'];
    const origAdd = g['addEventListener'];
    const origRemove = g['removeEventListener'];

    try {
      // 1. Bare environment -> noop mode, zero errors.
      delete g['BroadcastChannel'];
      delete g['localStorage'];
      const noopBus = createTabSync({ storage: null });
      expect(noopBus.transportMode).toBe('noop');
      expect(noopBus.publish('auth.changed', { authenticated: true }).seq).toBe(1);
      noopBus.close();

      // 2. Global BroadcastChannel constructor throwing -> falls back to global storage.
      g['BroadcastChannel'] = class ThrowingBC {
        constructor() {
          throw new Error('blocked');
        }
      };
      const storageHub = createMockStorageHub();
      const binding = storageHub.makeTabBinding('global');
      g['localStorage'] = binding.storage;
      g['addEventListener'] = binding.target.addEventListener;
      g['removeEventListener'] = binding.target.removeEventListener;

      const globalStorageBus = createTabSync();
      expect(globalStorageBus.transportMode).toBe('storage');
      globalStorageBus.close();

      // 3. Global BroadcastChannel working -> broadcast_channel mode.
      const hub = createMockBroadcastHub();
      g['BroadcastChannel'] = class MockGlobalBC {
        onmessage: ((ev: { data: unknown }) => void) | null = null;
        private readonly inner: BroadcastChannelLike;
        constructor(name: string) {
          this.inner = hub.create(name);
        }
        postMessage(m: unknown) {
          this.inner.postMessage(m);
        }
        close() {
          this.inner.close();
        }
      };
      const globalBcBus = createTabSync();
      expect(globalBcBus.transportMode).toBe('broadcast_channel');
      globalBcBus.close();

      // Late message delivered via a captured BroadcastChannel callback after close is ignored.
      let capturedChannel: BroadcastChannelLike | null = null;
      const lateBus = createTabSync({
        tabId: 'late-tab',
        createBroadcastChannel: (name) => {
          capturedChannel = hub.create(name);
          return capturedChannel;
        },
      });
      const savedOnMessage = capturedChannel!.onmessage;
      const lateListener = vi.fn();
      lateBus.subscribe(lateListener);
      lateBus.close();
      savedOnMessage?.({
        data: {
          version: 1,
          sender_tab_id: 'other',
          seq: 1,
          ts: 1,
          type: 'auth.changed',
          payload: { authenticated: false },
        },
      });
      expect(lateListener).not.toHaveBeenCalled();

      // 4. Bare environment with storage omitted -> noop mode.
      delete g['BroadcastChannel'];
      delete g['localStorage'];
      const bareBus = createTabSync();
      expect(bareBus.transportMode).toBe('noop');
      bareBus.close();
    } finally {
      if (origBC !== undefined) g['BroadcastChannel'] = origBC;
      else delete g['BroadcastChannel'];
      if (origLS !== undefined) g['localStorage'] = origLS;
      else delete g['localStorage'];
      if (origAdd !== undefined) g['addEventListener'] = origAdd;
      else delete g['addEventListener'];
      if (origRemove !== undefined) g['removeEventListener'] = origRemove;
      else delete g['removeEventListener'];
    }
  });
});
