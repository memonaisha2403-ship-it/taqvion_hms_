import {
  DB_STORAGE_KEY,
  OPD_BROADCAST_CHANNEL,
  applyDeltaFromServer,
  clearPendingTombstones,
  getDb,
  getPendingTombstones,
  getStoredSession,
  mergePendingTombstones,
  replaceDbFromServer,
  setCloudSyncHook,
  type HmsDatabase,
} from './store';

export type CloudSyncState = 'idle' | 'syncing' | 'synced' | 'pending' | 'offline' | 'conflict';

export interface CloudSyncStatus {
  state: CloudSyncState;
  revision: number;
  lastSyncedAt: string | null;
  lastBackupAt: string | null;
  backupCount: number;
  lastBackupChecksum: string | null;
  conflictsResolved: number;
  pendingMutations: number;
  backendMode: string;
  lastError: string | null;
  remoteSyncTick: number;
}

export interface BackupStatusResponse {
  autoBackupEnabled: boolean;
  revision: number;
  lastBackupAt: string | null;
  lastBackupFile: string | null;
  lastBackupBytes: number;
  lastBackupChecksum: string | null;
  backupCount: number;
  maxRollingBackups: number;
  recentBackups: { name: string; bytes: number; createdAt: string }[];
}

export interface MigrationAnalysis {
  schemaVersion: number;
  totalRecords: number;
  collectionCounts: Record<string, number>;
  duplicateEmails: string[];
  orphanMemberships: string[];
  invalidScheduleDoctorRefs: string[];
}

export interface MigrationReport {
  status: string;
  backupFile?: string;
  revision?: number;
  analysis: MigrationAnalysis;
  importedCounts: Record<string, number>;
  verifiedTotalServerRecords: number;
  timestamp: string;
}

const SYNC_QUEUE_KEY = 'taqvion_hms_sync_queue_v2';
const CLIENT_ID_KEY = 'taqvion_hms_client_id_v1';
const POLL_INTERVAL_NO_SSE_MS = 30_000;
const POLL_INTERVAL_WITH_SSE_MS = 60_000;
const REVISION_CHECK_MIN_GAP_MS = 5_000;
const FOCUS_CHECK_MIN_GAP_MS = 10_000;

interface QueuedSyncMutation {
  clientMutationId: string;
  baseRevision: number;
  delta?: Record<string, Record<string, unknown>[]>;
  db?: HmsDatabase;
  tombstones?: Record<string, Record<string, string>>;
  auditSequence?: number;
  queuedAt: string;
}

let status: CloudSyncStatus = {
  state: 'idle',
  revision: 0,
  lastSyncedAt: null,
  lastBackupAt: null,
  backupCount: 0,
  lastBackupChecksum: null,
  conflictsResolved: 0,
  pendingMutations: 0,
  backendMode: 'local',
  lastError: null,
  remoteSyncTick: 0,
};

let initialized = false;
let sse: EventSource | null = null;
let sseSupported: boolean | null = null;
let sseConnected = false;
let pushTimer: ReturnType<typeof setTimeout> | null = null;
let retryTimer: ReturnType<typeof setTimeout> | null = null;
let pollTimer: ReturnType<typeof setInterval> | null = null;
let sseReconnectTimer: ReturnType<typeof setTimeout> | null = null;
let retryAttempt = 0;
let pollFailureCount = 0;
let lastRevisionCheckMs = 0;
let lastFocusCheckMs = 0;
let lastSnapshotEtag: string | null = null;
let pushing = false;
let pulling = false;
let activePullPromise: Promise<boolean> | null = null;
let activeCheckPromise: Promise<boolean> | null = null;
let activeAuthToken: string | null = null;
let memoryOfflineQueue: QueuedSyncMutation[] | null = null;
let syncedFingerprints: Map<string, Map<string, string>> | null = null;
const statusListeners = new Set<(s: CloudSyncStatus) => void>();

function emitStatus(patch: Partial<CloudSyncStatus>): void {
  status = { ...status, ...patch };
  statusListeners.forEach((fn) => {
    try {
      fn(status);
    } catch {
      // ignore listener error
    }
  });
}

export function getCloudSyncStatus(): CloudSyncStatus {
  return status;
}

export function subscribeCloudSync(fn: (s: CloudSyncStatus) => void): () => void {
  statusListeners.add(fn);
  fn(status);
  return () => {
    statusListeners.delete(fn);
  };
}

function getClientId(): string {
  if (typeof window === 'undefined') return 'server';
  let id = window.localStorage.getItem(CLIENT_ID_KEY);
  if (!id) {
    id = `dev-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    window.localStorage.setItem(CLIENT_ID_KEY, id);
  }
  return id;
}

export function getAuthToken(): string | null {
  return getCurrentToken();
}

function getCurrentToken(): string | null {
  if (activeAuthToken) return activeAuthToken;
  const stored = getStoredSession();
  return stored?.sessionToken ?? null;
}

function authHeaders(extra?: Record<string, string>): Record<string, string> {
  const token = getCurrentToken();
  const headers: Record<string, string> = {
    'X-Client-Id': getClientId(),
    ...(extra ?? {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

function rebuildSyncedFingerprints(db: HmsDatabase): void {
  const map = new Map<string, Map<string, string>>();
  for (const [col, val] of Object.entries(db as unknown as Record<string, unknown>)) {
    if (!Array.isArray(val)) continue;
    const colMap = new Map<string, string>();
    for (const item of val) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Record<string, unknown>;
      if (typeof rec.id === 'string' && rec.id) {
        colMap.set(rec.id, JSON.stringify(rec));
      }
    }
    map.set(col, colMap);
  }
  syncedFingerprints = map;
}

function applyFingerprintsForDelta(
  changes: Record<string, Record<string, unknown>[]>,
  tombstones?: Record<string, Record<string, string>>
): void {
  if (!syncedFingerprints) return;
  for (const [col, rows] of Object.entries(changes || {})) {
    if (!Array.isArray(rows)) continue;
    let colMap = syncedFingerprints.get(col);
    if (!colMap) {
      colMap = new Map<string, string>();
      syncedFingerprints.set(col, colMap);
    }
    for (const rec of rows) {
      if (rec && typeof rec.id === 'string' && rec.id) {
        colMap.set(rec.id, JSON.stringify(rec));
      }
    }
  }
  if (tombstones) {
    for (const [col, idMap] of Object.entries(tombstones)) {
      const colMap = syncedFingerprints.get(col);
      if (!colMap || !idMap) continue;
      for (const id of Object.keys(idMap)) {
        colMap.delete(id);
      }
    }
  }
}

function computeClientDelta(db: HmsDatabase): Record<string, Record<string, unknown>[]> | null {
  if (!syncedFingerprints) return null;
  const delta: Record<string, Record<string, unknown>[]> = {};
  for (const [col, val] of Object.entries(db as unknown as Record<string, unknown>)) {
    if (!Array.isArray(val)) continue;
    const prevCol = syncedFingerprints.get(col);
    const changed: Record<string, unknown>[] = [];
    for (const item of val) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Record<string, unknown>;
      if (typeof rec.id !== 'string' || !rec.id) continue;
      const fp = JSON.stringify(rec);
      if (!prevCol || prevCol.get(rec.id) !== fp) {
        changed.push(rec);
      }
    }
    if (changed.length > 0) {
      delta[col] = changed;
    }
  }
  return delta;
}

function mergeDeltaMaps(
  base: Record<string, Record<string, unknown>[]> | undefined,
  next: Record<string, Record<string, unknown>[]>
): Record<string, Record<string, unknown>[]> {
  const out: Record<string, Record<string, unknown>[]> = {};
  const addMap = (src: Record<string, Record<string, unknown>[]> | undefined) => {
    if (!src) return;
    for (const [col, rows] of Object.entries(src)) {
      if (!Array.isArray(rows) || rows.length === 0) continue;
      const byId = new Map<string, Record<string, unknown>>();
      for (const existing of out[col] ?? []) {
        if (typeof existing.id === 'string') byId.set(existing.id, existing);
      }
      for (const row of rows) {
        if (row && typeof row.id === 'string') byId.set(row.id, row);
      }
      out[col] = [...byId.values()];
    }
  };
  addMap(base);
  addMap(next);
  return out;
}

function loadOfflineQueue(): QueuedSyncMutation[] {
  if (typeof window === 'undefined') return [];
  if (memoryOfflineQueue && memoryOfflineQueue.length > 0) {
    return memoryOfflineQueue;
  }
  try {
    const raw = window.localStorage.getItem(SYNC_QUEUE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return memoryOfflineQueue ?? [];
  }
}

function saveOfflineQueue(queue: QueuedSyncMutation[]): void {
  if (typeof window === 'undefined') return;
  if (queue.length === 0) {
    memoryOfflineQueue = null;
    try {
      window.localStorage.removeItem(SYNC_QUEUE_KEY);
    } catch {
      // ignore storage cleanup errors
    }
    emitStatus({ pendingMutations: 0 });
    return;
  }

  const combinedTombstones: Record<string, Record<string, string>> = {};
  let combinedDelta: Record<string, Record<string, unknown>[]> | undefined;
  let allDelta = true;
  for (const q of queue) {
    if (q.tombstones) {
      for (const [col, map] of Object.entries(q.tombstones)) {
        if (!combinedTombstones[col]) combinedTombstones[col] = {};
        Object.assign(combinedTombstones[col], map);
      }
    }
    if (q.delta) {
      combinedDelta = mergeDeltaMaps(combinedDelta, q.delta);
    } else {
      allDelta = false;
    }
  }
  const latest = queue[queue.length - 1];
  const compacted: QueuedSyncMutation = allDelta
    ? {
        clientMutationId: latest.clientMutationId,
        baseRevision: latest.baseRevision,
        delta: combinedDelta ?? {},
        tombstones: Object.keys(combinedTombstones).length > 0 ? combinedTombstones : latest.tombstones,
        auditSequence: latest.auditSequence,
        queuedAt: latest.queuedAt,
      }
    : {
        ...latest,
        tombstones: Object.keys(combinedTombstones).length > 0 ? combinedTombstones : latest.tombstones,
      };
  memoryOfflineQueue = [compacted];
  try {
    window.localStorage.setItem(SYNC_QUEUE_KEY, JSON.stringify([compacted]));
    memoryOfflineQueue = null;
  } catch {
    // Keep compacted mutation in memory so flushSyncNow still uploads it reliably
  }
  emitStatus({ pendingMutations: 1 });
}

/** Apply an authoritative server snapshot returned by an atomic server mutation (e.g. tenant provisioning). */
export function applyServerSnapshot(db: HmsDatabase, revision?: number, updatedAt?: string): void {
  if (!db || db.schemaVersion !== 11) return;
  replaceDbFromServer(db);
  rebuildSyncedFingerprints(db);
  saveOfflineQueue([]);
  clearPendingTombstones();
  lastSnapshotEtag = null;
  emitStatus({
    state: 'synced',
    revision: typeof revision === 'number' ? revision : status.revision,
    lastSyncedAt: updatedAt ?? new Date().toISOString(),
    lastError: null,
    remoteSyncTick: status.remoteSyncTick + 1,
  });
}

function makeMutationId(): string {
  return `mut-${getClientId()}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
}

function clearRetryTimer(): void {
  if (retryTimer) {
    clearTimeout(retryTimer);
    retryTimer = null;
  }
}

function scheduleRetry(): void {
  if (typeof window === 'undefined' || retryTimer) return;
  if (!getCurrentToken() || loadOfflineQueue().length === 0) return;
  const delays = [3000, 6000, 12000, 20000, 30000];
  const delay = delays[Math.min(retryAttempt, delays.length - 1)];
  retryAttempt += 1;
  retryTimer = setTimeout(() => {
    retryTimer = null;
    if (navigator.onLine && loadOfflineQueue().length > 0) {
      void flushMutationQueue();
    }
  }, delay);
}

function updateSseCapability(flag: unknown): void {
  if (typeof flag !== 'boolean') return;
  const prev = sseSupported;
  sseSupported = flag;
  if (flag === false) {
    disconnectEventStream();
  }
  if (prev !== flag && pollTimer) {
    stopPolling();
    startPolling();
  }
}

/**
 * Pull authoritative tenant-scoped updates from server.
 * Uses incremental `/api/v1/state/delta` whenever a baseline revision exists (saving massive transfer),
 * and falls back to ETag-validated `/api/v1/state/snapshot` only when needed.
 */
export async function pullServerSnapshot(forceOverwrite = false): Promise<boolean> {
  if (typeof window === 'undefined') return false;
  if (activePullPromise && !forceOverwrite) {
    return activePullPromise;
  }

  const run = async (): Promise<boolean> => {
    const token = getCurrentToken();
    if (!token) {
      emitStatus({ state: loadOfflineQueue().length > 0 ? 'pending' : 'idle' });
      return false;
    }
    if (!navigator.onLine) {
      emitStatus({ state: 'offline', lastError: 'Device is offline; showing cached copy.' });
      return false;
    }

    const pending = loadOfflineQueue();
    if (pending.length > 0 && !forceOverwrite) {
      await flushMutationQueue();
      return loadOfflineQueue().length === 0;
    }

    pulling = true;
    emitStatus({ state: 'syncing', lastError: null });
    try {
      // Incremental delta sync whenever we already hold a synced baseline
      if (!forceOverwrite && status.revision > 0 && syncedFingerprints) {
        const deltaRes = await fetch(
          `/api/v1/state/delta?sinceRevision=${encodeURIComponent(String(status.revision))}`,
          {
            method: 'GET',
            headers: authHeaders({ Accept: 'application/json' }),
            cache: 'no-store',
          }
        );
        if (deltaRes.status === 401) {
          emitStatus({ state: 'idle', lastError: 'Session expired. Please sign in again.' });
          return false;
        }
        if (deltaRes.ok) {
          const dBody = (await deltaRes.json()) as {
            revision: number;
            updatedAt?: string;
            unchanged?: boolean;
            fullSnapshotRequired?: boolean;
            auditSequence?: number;
            changes?: Record<string, Record<string, unknown>[]>;
            tombstones?: Record<string, Record<string, string>>;
            lastBackupAt?: string | null;
            backupCount?: number;
            lastBackupChecksum?: string | null;
            backend?: string;
          };

          if (!dBody.fullSnapshotRequired) {
            if (dBody.unchanged) {
              emitStatus({
                state: 'synced',
                revision: dBody.revision,
                backendMode: dBody.backend ?? status.backendMode,
                lastError: null,
              });
              return false;
            }
            const applied = applyDeltaFromServer(
              dBody.changes ?? {},
              dBody.tombstones,
              dBody.auditSequence
            );
            applyFingerprintsForDelta(dBody.changes ?? {}, dBody.tombstones);
            const hadNewRevision = dBody.revision > status.revision;
            emitStatus({
              state: 'synced',
              revision: dBody.revision,
              backendMode: dBody.backend ?? status.backendMode,
              lastSyncedAt: dBody.updatedAt ?? new Date().toISOString(),
              lastBackupAt: dBody.lastBackupAt ?? status.lastBackupAt,
              backupCount: dBody.backupCount ?? status.backupCount,
              lastBackupChecksum: dBody.lastBackupChecksum ?? status.lastBackupChecksum,
              lastError: null,
              remoteSyncTick: hadNewRevision && applied > 0 ? status.remoteSyncTick + 1 : status.remoteSyncTick,
            });
            return applied > 0;
          }
        } else if (deltaRes.status >= 500) {
          emitStatus({
            state: 'offline',
            lastError: `Database unavailable (${deltaRes.status}). Running on cached copy.`,
          });
          return false;
        }
      }

      // Full snapshot fetch (initial login, forceOverwrite, or server requested baseline) with ETag support
      const extraHeaders: Record<string, string> = { Accept: 'application/json' };
      if (!forceOverwrite && lastSnapshotEtag && syncedFingerprints) {
        extraHeaders['If-None-Match'] = lastSnapshotEtag;
      }
      const res = await fetch('/api/v1/state/snapshot', {
        method: 'GET',
        headers: authHeaders(extraHeaders),
        cache: 'no-store',
      });
      if (res.status === 304) {
        emitStatus({ state: 'synced', lastError: null });
        return false;
      }
      if (res.status === 401) {
        emitStatus({ state: 'idle', lastError: 'Session expired. Please sign in again.' });
        return false;
      }
      if (!res.ok) {
        emitStatus({
          state: 'offline',
          lastError: `Server unavailable (${res.status}). Running on cached copy.`,
        });
        return false;
      }
      const etag = res.headers.get('ETag');
      if (etag) lastSnapshotEtag = etag;

      const body = (await res.json()) as {
        revision: number;
        backend?: string;
        sseSupported?: boolean;
        updatedAt?: string;
        lastBackupAt?: string | null;
        backupCount?: number;
        lastBackupChecksum?: string | null;
        db: HmsDatabase;
      };
      if (!body?.db || body.db.schemaVersion !== 11) {
        emitStatus({ state: 'offline', lastError: 'Unexpected server schema version.' });
        return false;
      }
      updateSseCapability(body.sseSupported);

      const hadNewRevision = body.revision > status.revision && status.revision > 0;
      replaceDbFromServer(body.db);
      rebuildSyncedFingerprints(body.db);
      if (forceOverwrite) {
        saveOfflineQueue([]);
        clearPendingTombstones();
      }
      emitStatus({
        state: 'synced',
        revision: body.revision,
        backendMode: body.backend ?? 'express-transactional-store',
        lastSyncedAt: body.updatedAt ?? new Date().toISOString(),
        lastBackupAt: body.lastBackupAt ?? status.lastBackupAt,
        backupCount: body.backupCount ?? status.backupCount,
        lastBackupChecksum: body.lastBackupChecksum ?? status.lastBackupChecksum,
        lastError: null,
        remoteSyncTick: hadNewRevision ? status.remoteSyncTick + 1 : status.remoteSyncTick,
      });
      return true;
    } catch (err) {
      emitStatus({
        state: 'offline',
        lastError: err instanceof Error ? err.message : 'Network error reaching cloud sync server.',
      });
      return false;
    } finally {
      pulling = false;
      activePullPromise = null;
    }
  };

  activePullPromise = run();
  return activePullPromise;
}

/**
 * Lightweight revision check (~180 bytes). Only triggers an incremental delta fetch
 * when the server reports a strictly newer revision. Deduplicated and throttled.
 */
export async function checkServerRevision(force = false): Promise<boolean> {
  if (typeof window === 'undefined' || !getCurrentToken() || !navigator.onLine || pushing || pulling) {
    return false;
  }
  if (document.visibilityState === 'hidden') return false;

  const now = Date.now();
  if (!force && now - lastRevisionCheckMs < REVISION_CHECK_MIN_GAP_MS) {
    return false;
  }
  if (activeCheckPromise) {
    return activeCheckPromise;
  }

  // Flush any pending offline queue automatically
  if (loadOfflineQueue().length > 0) {
    void flushMutationQueue();
    return false;
  }

  lastRevisionCheckMs = now;
  const run = async (): Promise<boolean> => {
    try {
      const res = await fetch('/api/v1/sync/revision', {
        method: 'GET',
        headers: authHeaders({ Accept: 'application/json' }),
        cache: 'no-store',
      });
      if (!res.ok) {
        pollFailureCount += 1;
        if (res.status >= 500) {
          emitStatus({
            state: 'offline',
            lastError: `Database temporarily unavailable (${res.status}).`,
          });
        }
        return false;
      }
      pollFailureCount = 0;
      const body = (await res.json()) as {
        revision: number;
        sseSupported?: boolean;
        lastBackupAt?: string | null;
        backupCount?: number;
        lastBackupChecksum?: string | null;
      };
      updateSseCapability(body.sseSupported);
      if (typeof body.lastBackupAt === 'string') {
        emitStatus({
          lastBackupAt: body.lastBackupAt,
          backupCount: body.backupCount ?? status.backupCount,
          lastBackupChecksum: body.lastBackupChecksum ?? status.lastBackupChecksum,
        });
      }
      if (typeof body.revision === 'number' && body.revision > status.revision) {
        return await pullServerSnapshot(false);
      }
      return false;
    } catch {
      pollFailureCount += 1;
      return false;
    } finally {
      activeCheckPromise = null;
    }
  };

  activeCheckPromise = run();
  return activeCheckPromise;
}

async function flushMutationQueue(): Promise<void> {
  if (typeof window === 'undefined' || pushing) return;
  if (getStoredSession()?.isDemoAccess) {
    saveOfflineQueue([]);
    clearPendingTombstones();
    emitStatus({ state: 'idle', lastError: null });
    return;
  }
  const queue = loadOfflineQueue();
  if (queue.length === 0) return;

  const token = getCurrentToken();
  if (!token) {
    emitStatus({ state: 'pending', lastError: 'Changes queued — sign in to sync with cloud.' });
    return;
  }
  if (!navigator.onLine) {
    emitStatus({ state: 'offline', lastError: 'Offline — changes safely queued for auto-sync.' });
    return;
  }

  pushing = true;
  clearRetryTimer();
  emitStatus({ state: 'syncing', lastError: null });
  const latest = queue[queue.length - 1];
  const queuedTombstones = latest.tombstones ?? getPendingTombstones();

  const hasDeltaPayload = Boolean(latest.delta);
  const payload = hasDeltaPayload
    ? {
        clientMutationId: latest.clientMutationId,
        baseRevision: status.revision || latest.baseRevision,
        clientId: getClientId(),
        preferDelta: true,
        delta: {
          ...latest.delta,
          ...(typeof latest.auditSequence === 'number' ? { auditSequence: latest.auditSequence } : {}),
        },
        tombstones: queuedTombstones,
      }
    : {
        clientMutationId: latest.clientMutationId,
        baseRevision: status.revision || latest.baseRevision,
        clientId: getClientId(),
        preferDelta: Boolean(syncedFingerprints),
        db: latest.db,
        tombstones: queuedTombstones,
      };

  try {
    const res = await fetch('/api/v1/state/sync', {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    });

    if (res.status === 401) {
      emitStatus({
        state: 'pending',
        lastError: 'Session expired. Pending changes preserved locally — sign in to sync.',
      });
      return;
    }

    if (res.status === 403) {
      saveOfflineQueue([]);
      clearPendingTombstones(queuedTombstones);
      emitStatus({
        state: 'idle',
        lastError: 'Queued local change was rejected by server permissions (403). Please refresh to reload authorized data.',
      });
      return;
    }

    if (!res.ok) {
      emitStatus({
        state: 'offline',
        lastError: `Sync failed (${res.status}). Changes queued safely for auto-retry.`,
      });
      scheduleRetry();
      return;
    }

    const body = (await res.json()) as {
      revision: number;
      updatedAt: string;
      conflictsResolved?: number;
      lastBackupAt?: string | null;
      backupCount?: number;
      lastBackupChecksum?: string | null;
      delta?: Record<string, Record<string, unknown>[]>;
      tombstones?: Record<string, Record<string, string>>;
      auditSequence?: number;
      db?: HmsDatabase;
    };

    // Only clear queue if no newer edit was added while this upload was in flight
    const currentQueue = loadOfflineQueue();
    const stillSameMutation =
      currentQueue.length > 0 && currentQueue[currentQueue.length - 1].clientMutationId === latest.clientMutationId;

    clearPendingTombstones(queuedTombstones);

    if (stillSameMutation) {
      saveOfflineQueue([]);
      if (body.db && body.db.schemaVersion === 11) {
        replaceDbFromServer(body.db);
        rebuildSyncedFingerprints(body.db);
      } else if (body.delta) {
        if (latest.delta) {
          applyFingerprintsForDelta(latest.delta, queuedTombstones);
        }
        applyDeltaFromServer(body.delta, body.tombstones, body.auditSequence);
        applyFingerprintsForDelta(body.delta, body.tombstones);
      }
      lastSnapshotEtag = null;
      retryAttempt = 0;
      emitStatus({
        state: 'synced',
        revision: body.revision,
        lastSyncedAt: body.updatedAt,
        lastBackupAt: body.lastBackupAt ?? status.lastBackupAt,
        backupCount: body.backupCount ?? status.backupCount,
        lastBackupChecksum: body.lastBackupChecksum ?? status.lastBackupChecksum,
        conflictsResolved: status.conflictsResolved + (body.conflictsResolved ?? 0),
        lastError: null,
      });
    } else {
      pushing = false;
      void flushMutationQueue();
      return;
    }
  } catch {
    emitStatus({
      state: 'offline',
      lastError: 'Offline — changes safely queued and will auto-sync on reconnect.',
    });
    scheduleRetry();
  } finally {
    pushing = false;
  }
}

function schedulePush(db: HmsDatabase): void {
  if (typeof window === 'undefined') return;
  if (getStoredSession()?.isDemoAccess) return;
  const tombstones = getPendingTombstones();
  const prevQueue = loadOfflineQueue();
  const prevTombstones: Record<string, Record<string, string>> = {};
  for (const q of prevQueue) {
    if (!q.tombstones) continue;
    for (const [col, map] of Object.entries(q.tombstones)) {
      if (!prevTombstones[col]) prevTombstones[col] = {};
      Object.assign(prevTombstones[col], map);
    }
  }
  const mergedTombstones: Record<string, Record<string, string>> = { ...prevTombstones };
  for (const [col, map] of Object.entries(tombstones)) {
    mergedTombstones[col] = { ...(mergedTombstones[col] ?? {}), ...map };
  }

  // Send only dirty records when we already have a synced baseline!
  const computedDelta = computeClientDelta(db);
  const entry: QueuedSyncMutation = computedDelta !== null
    ? {
        clientMutationId: makeMutationId(),
        baseRevision: status.revision,
        delta: computedDelta,
        tombstones: mergedTombstones,
        auditSequence: db.auditSequence,
        queuedAt: new Date().toISOString(),
      }
    : {
        clientMutationId: makeMutationId(),
        baseRevision: status.revision,
        db,
        tombstones: mergedTombstones,
        queuedAt: new Date().toISOString(),
      };

  // Skip no-op empty delta pushes
  if (
    entry.delta &&
    Object.keys(entry.delta).length === 0 &&
    Object.keys(mergedTombstones).length === 0
  ) {
    return;
  }

  saveOfflineQueue([...prevQueue, entry]);
  if (getCurrentToken() && navigator.onLine) {
    emitStatus({ state: 'pending' });
  } else if (!navigator.onLine) {
    emitStatus({ state: 'offline', lastError: 'Offline — changes queued locally.' });
  }

  if (pushTimer) clearTimeout(pushTimer);
  pushTimer = setTimeout(() => {
    void flushMutationQueue();
  }, 250);
}

/** Immediately flush any queued local mutations to the server. */
export async function flushSyncNow(): Promise<boolean> {
  if (typeof window === 'undefined') return false;
  if (getStoredSession()?.isDemoAccess) return true;
  if (pushTimer) {
    clearTimeout(pushTimer);
    pushTimer = null;
  }
  for (let i = 0; i < 40 && pushing; i += 1) {
    await new Promise((r) => setTimeout(r, 100));
  }
  await flushMutationQueue();
  for (let i = 0; i < 40 && pushing; i += 1) {
    await new Promise((r) => setTimeout(r, 100));
  }
  if (loadOfflineQueue().length > 0 && navigator.onLine && getCurrentToken()) {
    await flushMutationQueue();
  }
  return !pushing && loadOfflineQueue().length === 0;
}

/** Force-push current local database via idempotent merge. */
export async function syncLocalChangesToServerNow(): Promise<boolean> {
  if (typeof window === 'undefined' || !navigator.onLine || !getCurrentToken()) return false;
  if (pushTimer) {
    clearTimeout(pushTimer);
    pushTimer = null;
  }
  try {
    await migrateLocalDataToServer();
    rebuildSyncedFingerprints(getDb());
    saveOfflineQueue([]);
    clearPendingTombstones();
    return true;
  } catch {
    return false;
  }
}

function disconnectEventStream(): void {
  sseConnected = false;
  if (sseReconnectTimer) {
    clearTimeout(sseReconnectTimer);
    sseReconnectTimer = null;
  }
  if (sse) {
    sse.close();
    sse = null;
  }
}

function connectEventStream(): void {
  if (typeof window === 'undefined' || typeof EventSource === 'undefined') return;
  // On serverless deployments (e.g. Vercel), SSE is closed immediately — rely on lightweight revision checks instead.
  if (sseSupported === false) return;
  const token = getCurrentToken();
  disconnectEventStream();
  if (!token) return;

  try {
    sse = new EventSource(`/api/v1/sync/events?token=${encodeURIComponent(token)}`);
    sse.onopen = () => {
      sseConnected = true;
    };
    sse.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data) as {
          type?: string;
          sseSupported?: boolean;
          revision?: number;
          sourceClientId?: string;
          lastBackupAt?: string | null;
          backupCount?: number;
          backend?: string;
        };
        if (msg.sseSupported === false) {
          updateSseCapability(false);
          return;
        }
        if (msg.backend || msg.lastBackupAt !== undefined) {
          emitStatus({
            backendMode: msg.backend ?? status.backendMode,
            lastBackupAt: msg.lastBackupAt ?? status.lastBackupAt,
            backupCount: msg.backupCount ?? status.backupCount,
          });
        }
        if (
          msg.type === 'revision' &&
          typeof msg.revision === 'number' &&
          msg.revision > status.revision &&
          msg.sourceClientId !== getClientId()
        ) {
          void pullServerSnapshot(false);
        }
      } catch {
        // ignore malformed keepalive
      }
    };
    sse.onerror = () => {
      disconnectEventStream();
      if (!navigator.onLine) {
        emitStatus({ state: 'offline' });
        return;
      }
      if (sseSupported === false) return;
      if (getCurrentToken()) {
        sseReconnectTimer = setTimeout(() => {
          connectEventStream();
        }, 15_000);
      }
    };
  } catch {
    // polling fallback remains active
  }
}

function startPolling(): void {
  if (pollTimer || typeof window === 'undefined') return;
  const intervalMs = sseConnected && sseSupported !== false
    ? POLL_INTERVAL_WITH_SSE_MS
    : POLL_INTERVAL_NO_SSE_MS;
  pollTimer = setInterval(() => {
    if (document.visibilityState === 'hidden') return;
    // Back off during consecutive backend outages
    if (pollFailureCount >= 3 && Math.random() < 0.5) return;
    void checkServerRevision();
  }, intervalMs);
}

function stopPolling(): void {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

/** Activate authenticated cloud sync right after login (or restored session). */
export async function startAuthenticatedCloudSync(
  token?: string | null,
  options?: { forceOverwrite?: boolean }
): Promise<void> {
  if (token) activeAuthToken = token;
  if (typeof window === 'undefined') return;
  if (!getCurrentToken()) return;

  if (options?.forceOverwrite) {
    lastSnapshotEtag = null;
    saveOfflineQueue([]);
    await pullServerSnapshot(true);
  } else {
    for (const q of loadOfflineQueue()) {
      mergePendingTombstones(q.tombstones);
    }

    if (loadOfflineQueue().length > 0 && navigator.onLine) {
      await flushMutationQueue();
    } else {
      await pullServerSnapshot(false);
    }
  }
  connectEventStream();
  startPolling();
}

/** Cleanly disconnect SSE and polling on logout (never deletes unsynced pending queue). */
export function stopAuthenticatedCloudSync(): void {
  activeAuthToken = null;
  syncedFingerprints = null;
  lastSnapshotEtag = null;
  disconnectEventStream();
  stopPolling();
  clearRetryTimer();
  emitStatus({
    revision: 0,
    state: loadOfflineQueue().length > 0 ? 'pending' : 'idle',
    lastError: null,
  });
}

export function initCloudSync(): void {
  if (typeof window === 'undefined' || initialized) return;
  initialized = true;
  setCloudSyncHook(schedulePush);

  const pending = loadOfflineQueue();
  for (const q of pending) {
    mergePendingTombstones(q.tombstones);
  }
  emitStatus({
    pendingMutations: pending.length,
    state: !navigator.onLine ? 'offline' : pending.length > 0 ? 'pending' : 'idle',
  });

  if (getCurrentToken()) {
    void startAuthenticatedCloudSync();
  }

  if (typeof BroadcastChannel !== 'undefined') {
    try {
      const ch = new BroadcastChannel(OPD_BROADCAST_CHANNEL);
      ch.onmessage = () => {
        if (getCurrentToken() && navigator.onLine && !pushing) {
          void checkServerRevision();
        }
      };
    } catch {
      // ignore if BroadcastChannel blocked
    }
  }

  window.addEventListener('online', () => {
    void flushMutationQueue().then(() => {
      if (getCurrentToken()) {
        void checkServerRevision(true);
        connectEventStream();
      }
    });
  });

  window.addEventListener('offline', () => {
    emitStatus({ state: 'offline', lastError: 'Device went offline — edits queued safely.' });
  });

  window.addEventListener('focus', () => {
    const now = Date.now();
    if (now - lastFocusCheckMs < FOCUS_CHECK_MIN_GAP_MS) return;
    lastFocusCheckMs = now;
    if (getCurrentToken() && navigator.onLine && !pushing) {
      void checkServerRevision();
    }
  });
}

/** Server Cloud Backup APIs */
export async function fetchBackupStatus(): Promise<BackupStatusResponse | null> {
  if (typeof window === 'undefined' || !getCurrentToken()) return null;
  try {
    const res = await fetch('/api/v1/backups/status', {
      headers: authHeaders({ Accept: 'application/json' }),
      cache: 'no-store',
    });
    if (!res.ok) return null;
    const body = (await res.json()) as BackupStatusResponse;
    emitStatus({
      lastBackupAt: body.lastBackupAt,
      backupCount: body.backupCount,
      lastBackupChecksum: body.lastBackupChecksum,
      revision: body.revision,
    });
    return body;
  } catch {
    return null;
  }
}

export async function triggerCloudBackupNow(): Promise<BackupStatusResponse> {
  const res = await fetch('/api/v1/backups/run', {
    method: 'POST',
    headers: authHeaders({ Accept: 'application/json' }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ message: `Backup failed (${res.status})` }));
    throw new Error(err.message || `Backup failed (${res.status})`);
  }
  const body = (await res.json()) as { status: BackupStatusResponse };
  emitStatus({
    lastBackupAt: body.status.lastBackupAt,
    backupCount: body.status.backupCount,
    lastBackupChecksum: body.status.lastBackupChecksum,
  });
  return body.status;
}

export async function verifyLatestCloudBackup(): Promise<{
  ok: boolean;
  file: string;
  checksumMatch: boolean;
  checksum: string;
  bytes: number;
  verifiedAt: string;
}> {
  const res = await fetch('/api/v1/backups/verify', {
    method: 'POST',
    headers: authHeaders({ Accept: 'application/json' }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ message: `Verification failed (${res.status})` }));
    throw new Error(err.message || `Verification failed (${res.status})`);
  }
  return res.json();
}

export async function downloadServerBackupJson(): Promise<void> {
  const res = await fetch('/api/v1/backups/download', {
    headers: authHeaders({ Accept: 'application/json' }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ message: `Download failed (${res.status})` }));
    throw new Error(err.message || `Download failed (${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `taqvion-hms-cloud-backup-rev${status.revision}-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** Analyze any HmsDatabase snapshot for counts, duplicate emails, and orphan links. */
export function analyzeDatabasePayload(db: HmsDatabase): MigrationAnalysis {
  const collectionCounts: Record<string, number> = {};
  let totalRecords = 0;

  for (const [key, value] of Object.entries(db)) {
    if (Array.isArray(value)) {
      collectionCounts[key] = value.length;
      totalRecords += value.length;
    }
  }

  const emailMap = new Map<string, number>();
  for (const u of db.users ?? []) {
    if (u.deletedAt !== null) continue;
    const norm = u.email.trim().toLowerCase();
    emailMap.set(norm, (emailMap.get(norm) ?? 0) + 1);
  }
  const duplicateEmails = [...emailMap.entries()]
    .filter(([, count]) => count > 1)
    .map(([email]) => email);

  const tenantIds = new Set((db.tenants ?? []).map((t) => t.id));
  const userIds = new Set((db.users ?? []).map((u) => u.id));
  const orphanMemberships = (db.memberships ?? [])
    .filter((m) => (m.tenantId !== 'platform' && !tenantIds.has(m.tenantId)) || !userIds.has(m.userId))
    .map((m) => m.id);

  const invalidScheduleDoctorRefs = (db.doctorSchedules ?? [])
    .filter((s) => s.deletedAt === null && !userIds.has(s.doctorId))
    .map((s) => s.id);

  return {
    schemaVersion: db.schemaVersion,
    totalRecords,
    collectionCounts,
    duplicateEmails,
    orphanMemberships,
    invalidScheduleDoctorRefs,
  };
}

/** Non-destructive local backup download from taqvion_hms_db_v11 (never clears storage). */
export function exportLocalBackupJson(): { filename: string; analysis: MigrationAnalysis; json: string } {
  const db = getDb();
  const analysis = analyzeDatabasePayload(db);
  const raw =
    typeof window !== 'undefined'
      ? window.localStorage.getItem(DB_STORAGE_KEY) || JSON.stringify(db)
      : JSON.stringify(db);
  const filename = `taqvion-hms-backup-v${db.schemaVersion}-${new Date().toISOString().slice(0, 10)}.json`;
  return { filename, analysis, json: raw };
}

export function triggerBackupDownload(): MigrationAnalysis {
  const { filename, analysis, json } = exportLocalBackupJson();
  if (typeof window !== 'undefined') {
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }
  return analysis;
}

/** Safe, idempotent migration of localStorage data to the server database (preserves local backup). */
export async function migrateLocalDataToServer(): Promise<MigrationReport> {
  const db = getDb();
  const res = await fetch('/api/v1/migration/import', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ db, clientId: getClientId() }),
  });
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ message: `Migration failed (${res.status})` }));
    throw new Error(errBody.message || `Migration failed (${res.status})`);
  }
  const report = (await res.json()) as MigrationReport;
  if (typeof report.revision === 'number') {
    emitStatus({
      state: 'synced',
      revision: report.revision,
      lastSyncedAt: report.timestamp,
      lastError: null,
    });
  }
  return report;
}
