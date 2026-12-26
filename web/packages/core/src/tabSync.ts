/**
 * Cross-tab real-time synchronization bus supporting BroadcastChannel with
 * automatic fallback to storage events, strict self-message filtering,
 * (sender_tab_id, seq) deduplication, and immediate active-session stream
 * teardown on cross-tab `session.deleted`.
 *
 * Zero direct DOM or browser global type dependencies.
 */

export const CORE_TAB_SYNC_EVENT_TYPES = [
  'session.created',
  'session.deleted',
  'session.updated',
  'session.archived',
  'branch.switched',
  'auth.changed',
] as const;

export const EXTENDED_TAB_SYNC_EVENT_TYPES = [
  'session.renamed',
  'session.restored',
  'session.visibility_changed',
  'session.branch_switched',
  'session.stream_status',
] as const;

export const TAB_SYNC_EVENT_TYPES = [
  ...CORE_TAB_SYNC_EVENT_TYPES,
  ...EXTENDED_TAB_SYNC_EVENT_TYPES,
] as const;

export type CoreTabSyncEventType = (typeof CORE_TAB_SYNC_EVENT_TYPES)[number];
export type ExtendedTabSyncEventType =
  (typeof EXTENDED_TAB_SYNC_EVENT_TYPES)[number];
export type TabSyncEventType = (typeof TAB_SYNC_EVENT_TYPES)[number];

const TAB_SYNC_EVENT_SET: ReadonlySet<string> = new Set<string>(
  TAB_SYNC_EVENT_TYPES,
);

export function isTabSyncEventType(value: unknown): value is TabSyncEventType {
  return typeof value === 'string' && TAB_SYNC_EVENT_SET.has(value);
}

export interface TabSyncPayloadMap {
  'session.created': { session_id: string; title?: string };
  'session.deleted': { session_id: string; share_revoked?: boolean };
  'session.updated': {
    session_id: string;
    title?: string;
    pinned?: boolean;
    visibility?: string;
  };
  'session.archived': { session_id: string; archived: boolean };
  'branch.switched': { session_id: string; branch_head_id: string };
  'auth.changed': { authenticated: boolean; reason?: string };
  'session.renamed': { session_id: string; title: string };
  'session.restored': { session_id: string };
  'session.visibility_changed': {
    session_id: string;
    visibility: string;
    share_revoked?: boolean;
  };
  'session.branch_switched': { session_id: string; branch_head_id: string };
  'session.stream_status': {
    session_id: string;
    run_id?: string;
    streaming: boolean;
  };
}

export interface TabSyncEnvelope<T extends TabSyncEventType = TabSyncEventType> {
  version: 1;
  sender_tab_id: string;
  seq: number;
  ts: number;
  type: T;
  payload: TabSyncPayloadMap[T];
}

export interface BroadcastChannelLike {
  postMessage(message: unknown): void;
  close(): void;
  onmessage: ((event: { data: unknown }) => void) | null;
}

export interface StorageLike {
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface StorageEventLike {
  key: string | null;
  newValue: string | null;
}

export interface StorageEventTargetLike {
  addEventListener(
    type: 'storage',
    listener: (event: StorageEventLike) => void,
  ): void;
  removeEventListener(
    type: 'storage',
    listener: (event: StorageEventLike) => void,
  ): void;
}

export type TabSyncTransportMode = 'broadcast_channel' | 'storage' | 'noop';

export type TabSyncListener<T extends TabSyncEventType = TabSyncEventType> = (
  envelope: TabSyncEnvelope<T>,
) => void;

export interface TabSyncOptions {
  namespace?: string;
  tabId?: string;
  now?: () => number;
  disableBroadcastChannel?: boolean;
  createBroadcastChannel?: (name: string) => BroadcastChannelLike;
  storage?: StorageLike | null;
  storageEventTarget?: StorageEventTargetLike | null;
}

export interface DisconnectableStream {
  disconnect(): void;
}

export interface TabSyncBus {
  readonly tabId: string;
  readonly channelName: string;
  readonly transportMode: TabSyncTransportMode;
  publish<T extends TabSyncEventType>(
    type: T,
    payload: TabSyncPayloadMap[T],
  ): TabSyncEnvelope<T>;
  subscribe(listener: TabSyncListener): () => void;
  on<T extends TabSyncEventType>(
    type: T,
    listener: TabSyncListener<T>,
  ): () => void;
  attachStreamClient(
    streamClient: DisconnectableStream,
    getActiveSessionId: () => string | null,
    onSessionDeleted?: (envelope: TabSyncEnvelope<'session.deleted'>) => void,
  ): () => void;
  close(): void;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseEnvelope(raw: unknown): TabSyncEnvelope | null {
  if (!isRecord(raw)) {
    return null;
  }
  if (
    raw['version'] !== 1 ||
    typeof raw['sender_tab_id'] !== 'string' ||
    raw['sender_tab_id'].length === 0 ||
    typeof raw['seq'] !== 'number' ||
    !Number.isSafeInteger(raw['seq']) ||
    raw['seq'] <= 0 ||
    typeof raw['ts'] !== 'number' ||
    !Number.isFinite(raw['ts']) ||
    !isTabSyncEventType(raw['type']) ||
    !isRecord(raw['payload'])
  ) {
    return null;
  }
  return raw as unknown as TabSyncEnvelope;
}

type GlobalBroadcastChannelCtor = new (name: string) => BroadcastChannelLike;

function resolveDefaultBroadcastChannel(
  name: string,
): BroadcastChannelLike | null {
  const g = globalThis as Record<string, unknown>;
  const ctor = g['BroadcastChannel'];
  if (typeof ctor !== 'function') {
    return null;
  }
  try {
    return new (ctor as GlobalBroadcastChannelCtor)(name);
  } catch {
    return null;
  }
}

function resolveDefaultStorage(): {
  storage: StorageLike;
  target: StorageEventTargetLike;
} | null {
  const g = globalThis as Record<string, unknown>;
  const storage = g['localStorage'];
  const addListener = g['addEventListener'];
  const removeListener = g['removeEventListener'];
  if (
    isRecord(storage) &&
    typeof storage['setItem'] === 'function' &&
    typeof storage['removeItem'] === 'function' &&
    typeof addListener === 'function' &&
    typeof removeListener === 'function'
  ) {
    return {
      storage: storage as unknown as StorageLike,
      target: g as unknown as StorageEventTargetLike,
    };
  }
  return null;
}

let tabCounter = 0;

export function createTabSync(options: TabSyncOptions = {}): TabSyncBus {
  const namespace = options.namespace ?? 'gag';
  const channelName = `${namespace}:tab-sync`;
  const storageEventKey = `${channelName}:event`;
  const clock = options.now ?? (() => Date.now());

  tabCounter += 1;
  const tabId = options.tabId ?? `tab_${clock()}_${tabCounter}`;

  let seq = 0;
  let closed = false;
  const listeners = new Set<TabSyncListener>();
  const lastSeqBySender = new Map<string, number>();

  function handleIncoming(raw: unknown): void {
    if (closed) {
      return;
    }
    const envelope = parseEnvelope(raw);
    if (!envelope) {
      return;
    }
    // Strictly ignore messages originated by this tab.
    if (envelope.sender_tab_id === tabId) {
      return;
    }
    // Deduplicate by (sender_tab_id, seq) monotonic high-water mark.
    const prevSeq = lastSeqBySender.get(envelope.sender_tab_id) ?? 0;
    if (envelope.seq <= prevSeq) {
      return;
    }
    lastSeqBySender.set(envelope.sender_tab_id, envelope.seq);

    for (const listener of listeners) {
      listener(envelope);
    }
  }

  let transportMode: TabSyncTransportMode = 'noop';
  let channel: BroadcastChannelLike | null = null;
  let storage: StorageLike | null = null;
  let storageTarget: StorageEventTargetLike | null = null;
  let storageHandler: ((event: StorageEventLike) => void) | null = null;

  if (!options.disableBroadcastChannel) {
    if (options.createBroadcastChannel) {
      try {
        channel = options.createBroadcastChannel(channelName);
      } catch {
        channel = null;
      }
    } else {
      channel = resolveDefaultBroadcastChannel(channelName);
    }
  }

  if (channel) {
    transportMode = 'broadcast_channel';
    channel.onmessage = (event) => {
      handleIncoming(event.data);
    };
  } else {
    if (options.storage && options.storageEventTarget) {
      storage = options.storage;
      storageTarget = options.storageEventTarget;
    } else if (options.storage !== null) {
      const defaults = resolveDefaultStorage();
      if (defaults) {
        storage = defaults.storage;
        storageTarget = defaults.target;
      }
    }

    if (storage && storageTarget) {
      transportMode = 'storage';
      storageHandler = (event: StorageEventLike) => {
        if (event.key !== storageEventKey || event.newValue === null) {
          return;
        }
        try {
          handleIncoming(JSON.parse(event.newValue));
        } catch {
          // Ignore malformed JSON from unrelated writers.
        }
      };
      storageTarget.addEventListener('storage', storageHandler);
    }
  }

  function publish<T extends TabSyncEventType>(
    type: T,
    payload: TabSyncPayloadMap[T],
  ): TabSyncEnvelope<T> {
    seq += 1;
    const envelope: TabSyncEnvelope<T> = {
      version: 1,
      sender_tab_id: tabId,
      seq,
      ts: clock(),
      type,
      payload,
    };

    if (closed) {
      return envelope;
    }

    if (transportMode === 'broadcast_channel' && channel) {
      channel.postMessage(envelope);
    } else if (transportMode === 'storage' && storage) {
      try {
        storage.setItem(storageEventKey, JSON.stringify(envelope));
        storage.removeItem(storageEventKey);
      } catch {
        // Ignore storage quota or sandbox restriction errors cleanly.
      }
    }

    return envelope;
  }

  function subscribe(listener: TabSyncListener): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  function on<T extends TabSyncEventType>(
    type: T,
    listener: TabSyncListener<T>,
  ): () => void {
    return subscribe((envelope) => {
      if (envelope.type === type) {
        listener(envelope as TabSyncEnvelope<T>);
      }
    });
  }

  function attachStreamClient(
    streamClient: DisconnectableStream,
    getActiveSessionId: () => string | null,
    onSessionDeleted?: (envelope: TabSyncEnvelope<'session.deleted'>) => void,
  ): () => void {
    return on('session.deleted', (envelope) => {
      const activeId = getActiveSessionId();
      if (activeId !== null && envelope.payload.session_id === activeId) {
        streamClient.disconnect();
        onSessionDeleted?.(envelope);
      }
    });
  }

  function close(): void {
    if (closed) {
      return;
    }
    closed = true;
    listeners.clear();
    if (channel) {
      channel.onmessage = null;
      channel.close();
      channel = null;
    }
    if (storageTarget && storageHandler) {
      storageTarget.removeEventListener('storage', storageHandler);
      storageHandler = null;
    }
  }

  return {
    tabId,
    channelName,
    transportMode,
    publish,
    subscribe,
    on,
    attachStreamClient,
    close,
  };
}
