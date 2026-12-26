/**
 * Pure in-memory draft handoff registry with strict owner verification,
 * consume-once semantics, and 30-second TTL expiration.
 *
 * Strictly zero URL, localStorage, or sessionStorage writes.
 */

export const DEFAULT_DRAFT_HANDOFF_TTL_MS = 30_000;

export interface DraftAttachmentRef {
  id: string;
  name: string;
  mimeType?: string;
  sizeBytes?: number;
}

export interface DraftHandoffInput {
  owner: string;
  text: string;
  attachments?: readonly DraftAttachmentRef[];
  context?: Readonly<Record<string, unknown>>;
  metadata?: Readonly<Record<string, unknown>>;
}

export interface DraftHandoffPayload {
  id: string;
  owner: string;
  text: string;
  attachments: DraftAttachmentRef[];
  context?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  createdAtMs: number;
  expiresAtMs: number;
}

export interface DraftHandoffTicket {
  id: string;
  owner: string;
  expiresAtMs: number;
}

export interface DraftHandoffStoreOptions {
  ttlMs?: number;
  now?: () => number;
  idGenerator?: () => string;
}

export interface DraftHandoffStore {
  readonly ttlMs: number;
  put(input: DraftHandoffInput, nowMs?: number): DraftHandoffTicket;
  consume(id: string, owner: string, nowMs?: number): DraftHandoffPayload | null;
  revoke(id: string, owner: string): boolean;
  purgeExpired(nowMs?: number): number;
  size(nowMs?: number): number;
  clear(): void;
}

function cloneAttachments(
  attachments?: readonly DraftAttachmentRef[],
): DraftAttachmentRef[] {
  if (!attachments || attachments.length === 0) {
    return [];
  }
  return attachments.map((item) => ({ ...item }));
}

function cloneRecord(
  record?: Readonly<Record<string, unknown>>,
): Record<string, unknown> | undefined {
  if (!record) {
    return undefined;
  }
  return { ...record };
}

export function createDraftHandoffStore(
  options: DraftHandoffStoreOptions = {},
): DraftHandoffStore {
  const ttlMs = options.ttlMs ?? DEFAULT_DRAFT_HANDOFF_TTL_MS;
  const clock = options.now ?? (() => Date.now());
  let counter = 0;
  const generateId =
    options.idGenerator ??
    (() => {
      counter += 1;
      return `draft_${clock()}_${counter}`;
    });

  const entries = new Map<string, DraftHandoffPayload>();

  function purgeExpired(nowMs = clock()): number {
    let removed = 0;
    for (const [id, entry] of entries) {
      if (nowMs >= entry.expiresAtMs) {
        entries.delete(id);
        removed += 1;
      }
    }
    return removed;
  }

  function put(input: DraftHandoffInput, nowMs = clock()): DraftHandoffTicket {
    const owner = input.owner.trim();
    if (owner.length === 0) {
      throw new Error('draftHandoff owner must be a non-empty string');
    }
    purgeExpired(nowMs);
    const id = generateId();
    const expiresAtMs = nowMs + ttlMs;
    const stored: DraftHandoffPayload = {
      id,
      owner,
      text: input.text,
      attachments: cloneAttachments(input.attachments),
      context: cloneRecord(input.context),
      metadata: cloneRecord(input.metadata),
      createdAtMs: nowMs,
      expiresAtMs,
    };
    entries.set(id, stored);
    return { id, owner, expiresAtMs };
  }

  function consume(
    id: string,
    owner: string,
    nowMs = clock(),
  ): DraftHandoffPayload | null {
    const entry = entries.get(id);
    if (!entry) {
      return null;
    }
    if (nowMs >= entry.expiresAtMs) {
      entries.delete(id);
      return null;
    }
    if (entry.owner !== owner.trim()) {
      return null;
    }
    entries.delete(id);
    return {
      ...entry,
      attachments: cloneAttachments(entry.attachments),
      context: cloneRecord(entry.context),
      metadata: cloneRecord(entry.metadata),
    };
  }

  function revoke(id: string, owner: string): boolean {
    const entry = entries.get(id);
    if (!entry || entry.owner !== owner.trim()) {
      return false;
    }
    return entries.delete(id);
  }

  function size(nowMs = clock()): number {
    purgeExpired(nowMs);
    return entries.size;
  }

  function clear(): void {
    entries.clear();
  }

  return {
    ttlMs,
    put,
    consume,
    revoke,
    purgeExpired,
    size,
    clear,
  };
}

/**
 * Pure in-memory branch-isolated draft store keyed by (session_id, branch_head_id).
 */
export interface BranchDraftStore {
  get(sessionId: string, branchHeadId: string): string;
  set(sessionId: string, branchHeadId: string, text: string): void;
  delete(sessionId: string, branchHeadId: string): boolean;
  clearSession(sessionId: string): number;
  clear(): void;
}

export function createBranchDraftStore(): BranchDraftStore {
  const drafts = new Map<string, string>();
  const makeKey = (sessionId: string, branchHeadId: string): string =>
    `${sessionId}\u001f${branchHeadId}`;

  return {
    get(sessionId: string, branchHeadId: string): string {
      return drafts.get(makeKey(sessionId, branchHeadId)) ?? '';
    },
    set(sessionId: string, branchHeadId: string, text: string): void {
      const key = makeKey(sessionId, branchHeadId);
      if (text.length === 0) {
        drafts.delete(key);
        return;
      }
      drafts.set(key, text);
    },
    delete(sessionId: string, branchHeadId: string): boolean {
      return drafts.delete(makeKey(sessionId, branchHeadId));
    },
    clearSession(sessionId: string): number {
      const prefix = `${sessionId}\u001f`;
      let removed = 0;
      for (const key of drafts.keys()) {
        if (key.startsWith(prefix)) {
          drafts.delete(key);
          removed += 1;
        }
      }
      return removed;
    },
    clear(): void {
      drafts.clear();
    },
  };
}
