import crypto from 'node:crypto';
import fs from 'node:fs';
import tls from 'node:tls';
import pg from 'pg';

const { Pool } = pg;

export type PgAuxKey = 'creds' | 'integrations' | 'otp_state' | 'demo_access';
export type PgKvKey = PgAuxKey | 'db' | 'meta';

export interface PgRecordUpsert {
  collection: string;
  id: string;
  tenantId: string | null;
  deletedAt: string | null;
  payload: Record<string, unknown>;
}

export interface PgRecordDelete {
  collection: string;
  id: string;
}

export interface PgMetaState {
  revision: number;
  updatedAt: string;
  schemaVersion: number;
  auditSequence: number;
  meta: Record<string, unknown>;
  credsUpdatedAt: string | null;
  integrationsUpdatedAt: string | null;
  otpUpdatedAt: string | null;
  demoAccessUpdatedAt: string | null;
}

export interface PgInitialState {
  mode: 'normalized' | 'migrated_from_kv';
  db: Record<string, unknown>;
  meta: Record<string, unknown>;
  creds: Record<string, unknown>;
  integrations: Record<string, unknown>;
  otp_state: Record<string, unknown>;
  demo_access?: Record<string, unknown>;
  recordRevisions: Map<string, Map<string, number>>;
  metaState: PgMetaState;
}

export interface PgDeltaChanges {
  revision: number;
  updatedAt: string;
  auditSequence: number;
  meta: Record<string, unknown>;
  records: {
    collection: string;
    id: string;
    tenantId: string | null;
    revision: number;
    deletedAt: string | null;
    payload: Record<string, unknown>;
  }[];
  credsUpdatedAt: string | null;
  integrationsUpdatedAt: string | null;
  otpUpdatedAt: string | null;
  demoAccessUpdatedAt: string | null;
}

export interface PgStateBundle {
  db: unknown;
  creds: Record<string, unknown>;
  meta: Record<string, unknown>;
  integrations?: Record<string, unknown>;
  otp_state?: Record<string, unknown>;
  demo_access?: Record<string, unknown>;
}

export type PgCaFormat = 'raw_pem' | 'escaped_pem' | 'base64_pem' | 'file' | 'none' | 'invalid';

export interface PgCaValidationResult {
  present: boolean;
  valid: boolean;
  format: PgCaFormat;
  pem?: string;
  certCount: number;
  errorCode?: string;
  expiresAt?: string;
  fingerprintPrefix?: string;
}

export interface PgSafeDiagnostics {
  provider: 'aiven' | 'neon' | 'supabase' | 'rds' | 'render' | 'postgresql' | 'local' | 'unconfigured';
  sourceEnv: string;
  isPooled: boolean;
  conflictingEnvVars: string[];
  strippedUrlParams: string[];
  caPresent: boolean;
  caPemValid: boolean;
  caFormat: PgCaFormat;
  caCertCount: number;
  caErrorCode: string | null;
  caExpiresAt: string | null;
  tlsVerificationEnabled: boolean;
  sslMode: 'disable' | 'require' | 'verify-ca' | 'verify-full' | 'none';
  errorCode: string | null;
  poolMax: number;
  poolTotalCount: number;
  poolIdleCount: number;
  poolWaitingCount: number;
  poolsCreated: number;
  deploymentVersion: string;
  pgBundleVersion: string;
}

export interface PgConnectionConfig {
  connectionString: string;
  host: string;
  port: number;
  user: string;
  password: string;
  database: string;
  ssl: false | { rejectUnauthorized: true; ca?: string; checkServerIdentity?: () => undefined };
  sslMode: 'disable' | 'require' | 'verify-ca' | 'verify-full';
  hasCustomCa: boolean;
  caValidation: PgCaValidationResult;
  sourceEnv: string;
  provider: PgSafeDiagnostics['provider'];
  conflictingEnvVars: string[];
  strippedUrlParams: string[];
}

export interface PgMetricsSnapshot {
  queries: number;
  fullLoads: number;
  incrementalLoads: number;
  metaChecks: number;
  recordUpserts: number;
  recordDeletes: number;
  auxWrites: number;
  bytesReadEstimate: number;
  bytesWrittenEstimate: number;
}

const metrics: PgMetricsSnapshot = {
  queries: 0,
  fullLoads: 0,
  incrementalLoads: 0,
  metaChecks: 0,
  recordUpserts: 0,
  recordDeletes: 0,
  auxWrites: 0,
  bytesReadEstimate: 0,
  bytesWrittenEstimate: 0,
};

export function getPgMetrics(): PgMetricsSnapshot {
  return { ...metrics };
}

export function resetPgMetrics(): void {
  metrics.queries = 0;
  metrics.fullLoads = 0;
  metrics.incrementalLoads = 0;
  metrics.metaChecks = 0;
  metrics.recordUpserts = 0;
  metrics.recordDeletes = 0;
  metrics.auxWrites = 0;
  metrics.bytesReadEstimate = 0;
  metrics.bytesWrittenEstimate = 0;
}

function getRawConnectionEntry(env: NodeJS.ProcessEnv = process.env): { url: string; sourceEnv: string } {
  const candidates: [string, string | undefined][] = [
    ['DATABASE_POOLED_URL', env.DATABASE_POOLED_URL],
    ['DATABASE_URL', env.DATABASE_URL],
    ['POSTGRES_URL', env.POSTGRES_URL],
    ['POSTGRES_PRISMA_URL', env.POSTGRES_PRISMA_URL],
    ['NEON_DATABASE_URL', env.NEON_DATABASE_URL],
  ];
  for (const [sourceEnv, val] of candidates) {
    const trimmed = typeof val === 'string' ? val.trim() : '';
    if (trimmed) return { url: trimmed, sourceEnv };
  }
  return { url: '', sourceEnv: '' };
}

function isLikelyPooledConnection(sourceEnv: string, host: string, port: number): boolean {
  if (sourceEnv === 'DATABASE_POOLED_URL' || sourceEnv === 'POSTGRES_PRISMA_URL') return true;
  const h = host.toLowerCase();
  if (h.includes('-pooler.') || h.includes('pgbouncer')) return true;
  if (port === 6543) return true;
  return false;
}

function resolveConfiguredPoolMax(env: NodeJS.ProcessEnv = process.env): number {
  // Serverless (Vercel): default to 1 connection per warm Lambda so concurrent bursts do not exhaust Aiven's small connection cap.
  const defaultMax = env.VERCEL ? 1 : 5;
  const configuredMax = Number(env.PG_POOL_MAX);
  if (Number.isFinite(configuredMax) && configuredMax >= 1 && configuredMax <= 20) {
    return Math.floor(configuredMax);
  }
  return defaultMax;
}

function getConnectionString(): string {
  return getRawConnectionEntry().url;
}

export function getPgConnectionSource(): string {
  return getRawConnectionEntry().sourceEnv;
}

export const PG_BUNDLE_VERSION = 'pgstore-tls-strict-v4-serverless-pool';

export function isPgCapacityError(err: unknown): boolean {
  if (!err) return false;
  const code = sanitizeConnectionErrorCode(err);
  return (
    code === '53300' ||
    code === '53400' ||
    code === '57P03' ||
    code === 'CONNECTION_TIMEOUT' ||
    code === 'ETIMEDOUT'
  );
}

function getDeploymentVersion(): string {
  const sha = (process.env.VERCEL_GIT_COMMIT_SHA || '').trim();
  if (sha) return sha.slice(0, 12);
  const dep = (process.env.VERCEL_DEPLOYMENT_ID || '').trim();
  if (dep) return dep.slice(0, 16);
  return 'local';
}

function detectProvider(host: string): PgSafeDiagnostics['provider'] {
  const h = host.toLowerCase();
  if (!h) return 'unconfigured';
  if (h === 'localhost' || h === '127.0.0.1' || h === '::1') return 'local';
  if (h.includes('aivencloud.com')) return 'aiven';
  if (h.includes('neon.tech')) return 'neon';
  if (h.includes('supabase.co') || h.includes('supabase.com')) return 'supabase';
  if (h.includes('amazonaws.com') || h.includes('.rds.')) return 'rds';
  if (h.includes('render.com')) return 'render';
  return 'postgresql';
}

function findConflictingEnvVars(selectedEnv: string, selectedHost: string, env: NodeJS.ProcessEnv): string[] {
  const keys = ['DATABASE_POOLED_URL', 'DATABASE_URL', 'POSTGRES_URL', 'POSTGRES_PRISMA_URL', 'NEON_DATABASE_URL'];
  const conflicts: string[] = [];
  for (const key of keys) {
    if (key === selectedEnv) continue;
    // Direct DATABASE_URL alongside DATABASE_POOLED_URL is expected and not a conflict
    if (selectedEnv === 'DATABASE_POOLED_URL' && key === 'DATABASE_URL') continue;
    const raw = typeof env[key] === 'string' ? env[key]!.trim() : '';
    if (!raw) continue;
    try {
      const parsed = new URL(raw);
      if (parsed.hostname.toLowerCase() !== selectedHost.toLowerCase()) {
        conflicts.push(key);
      }
    } catch {
      conflicts.push(key);
    }
  }
  return conflicts;
}

function normalizePemLineEndings(input: string): string {
  return input
    .replace(/^\uFEFF/, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .trim();
}

function extractCertBlocks(pem: string): string[] {
  const matches = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  return matches ? matches.map((b) => b.trim()) : [];
}

function validatePemWithNode(pem: string, format: Exclude<PgCaFormat, 'none' | 'invalid'>): PgCaValidationResult {
  const blocks = extractCertBlocks(pem);
  if (blocks.length === 0) {
    return { present: true, valid: false, format: 'invalid', certCount: 0, errorCode: 'CA_MISSING_PEM_MARKERS' };
  }
  const normalizedBundle = `${blocks.join('\n')}\n`;
  let latestExpiry = '';
  let fpPrefix = '';
  try {
    for (let i = 0; i < blocks.length; i += 1) {
      const cert = new crypto.X509Certificate(blocks[i]);
      if (i === 0) {
        latestExpiry = cert.validTo;
        fpPrefix = cert.fingerprint256.slice(0, 23);
      }
    }
  } catch {
    return { present: true, valid: false, format: 'invalid', certCount: blocks.length, errorCode: 'CA_X509_PARSE_FAILED' };
  }
  try {
    tls.createSecureContext({ ca: normalizedBundle });
  } catch {
    return { present: true, valid: false, format: 'invalid', certCount: blocks.length, errorCode: 'CA_SECURE_CONTEXT_FAILED' };
  }
  return {
    present: true,
    valid: true,
    format,
    pem: normalizedBundle,
    certCount: blocks.length,
    expiresAt: latestExpiry || undefined,
    fingerprintPrefix: fpPrefix || undefined,
  };
}

/**
 * Parse and validate CA certificate from raw PEM, escaped-newline PEM, quoted/JSON PEM,
 * base64-encoded PEM, or certificate file path using Node.js X509Certificate & tls.createSecureContext.
 * Never logs or returns certificate contents in errors.
 */
export function parseAndValidateCaCertificate(
  rawEnvCa: string | undefined,
  caFilePath?: string | undefined
): PgCaValidationResult {
  const raw = typeof rawEnvCa === 'string' ? rawEnvCa : '';
  if (raw.trim().length > 0) {
    let candidate = raw.replace(/^\uFEFF/, '').trim();
    let format: Exclude<PgCaFormat, 'none' | 'invalid'> = 'raw_pem';

    // Unwrap surrounding quotes (e.g. pasted as "..." or '...' in Vercel UI)
    if (
      candidate.length >= 2 &&
      ((candidate.startsWith('"') && candidate.endsWith('"')) ||
        (candidate.startsWith("'") && candidate.endsWith("'")))
    ) {
      candidate = candidate.slice(1, -1).trim();
    }

    // Handle double-escaped "\\n" or literal "\n" sequences from single-line env vars
    if (!candidate.includes('\n') && (candidate.includes('\\n') || candidate.includes('\\r'))) {
      candidate = candidate.replace(/\\\\r\\\\n/g, '\n').replace(/\\\\n/g, '\n').replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n').replace(/\\r/g, '\n');
      format = 'escaped_pem';
    } else if (candidate.includes('\\n') && !candidate.includes('-----BEGIN CERTIFICATE-----\n')) {
      candidate = candidate.replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n');
      format = 'escaped_pem';
    }

    candidate = normalizePemLineEndings(candidate);
    if (candidate.includes('-----BEGIN CERTIFICATE-----')) {
      return validatePemWithNode(candidate, format);
    }

    // Base64-encoded PEM fallback (strips whitespace and tolerates missing '=' padding)
    const compact = candidate.replace(/\s+/g, '');
    if (/^[A-Za-z0-9+/=_-]+$/.test(compact) && compact.length >= 64) {
      try {
        const standardB64 = compact.replace(/-/g, '+').replace(/_/g, '/');
        const padded = standardB64.length % 4 === 0
          ? standardB64
          : standardB64 + '='.repeat(4 - (standardB64.length % 4));
        const decoded = normalizePemLineEndings(Buffer.from(padded, 'base64').toString('utf8'));
        if (decoded.includes('-----BEGIN CERTIFICATE-----')) {
          return validatePemWithNode(decoded, 'base64_pem');
        }
      } catch {
        // fall through to invalid result
      }
    }

    return {
      present: true,
      valid: false,
      format: 'invalid',
      certCount: 0,
      errorCode: 'CA_UNRECOGNIZED_FORMAT',
    };
  }

  if (caFilePath && caFilePath.trim()) {
    try {
      const trimmed = caFilePath.trim();
      if (fs.existsSync(trimmed)) {
        const content = normalizePemLineEndings(fs.readFileSync(trimmed, 'utf8'));
        return validatePemWithNode(content, 'file');
      }
      return {
        present: true,
        valid: false,
        format: 'invalid',
        certCount: 0,
        errorCode: 'CA_FILE_NOT_FOUND',
      };
    } catch {
      return {
        present: true,
        valid: false,
        format: 'invalid',
        certCount: 0,
        errorCode: 'CA_FILE_UNREADABLE',
      };
    }
  }

  return { present: false, valid: false, format: 'none', certCount: 0 };
}

function sanitizeConnectionErrorCode(err: unknown): string {
  if (!err) return 'UNKNOWN_ERROR';
  const e = err as { code?: unknown; name?: unknown; message?: unknown };
  const code = typeof e.code === 'string' && e.code.trim() ? e.code.trim().toUpperCase() : '';
  if (code) return code;
  const msg = typeof e.message === 'string' ? e.message.toLowerCase() : '';
  if (msg.includes('self-signed certificate in certificate chain')) return 'SELF_SIGNED_CERT_IN_CHAIN';
  if (msg.includes('self-signed certificate')) return 'DEPTH_ZERO_SELF_SIGNED_CERT';
  if (msg.includes('unable to verify the first certificate')) return 'UNABLE_TO_VERIFY_LEAF_SIGNATURE';
  if (msg.includes('unable to get local issuer certificate')) return 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY';
  if (msg.includes('certificate has expired')) return 'CERT_HAS_EXPIRED';
  if (msg.includes('hostname/ip does not match')) return 'ERR_TLS_CERT_ALTNAME_INVALID';
  if (msg.includes('timeout')) return 'CONNECTION_TIMEOUT';
  if (msg.includes('password authentication failed')) return '28P01';
  if (msg.includes('ca_')) return String(e.message).split(':')[0].trim().toUpperCase();
  return 'CONNECTION_ERROR';
}

/**
 * Normalize any standard PostgreSQL URL (Aiven, RDS, Render, Supabase, self-hosted, legacy Neon)
 * for node-postgres (`pg`). ALWAYS strips ssl* query params AND parses discrete connection fields
 * so `pg-connection-string` cannot overwrite our explicit strict `ssl` object.
 *
 * SECURITY: Never sets `rejectUnauthorized: false`, never disables SSL on remote hosts.
 */
export function resolvePgConnectionConfig(
  rawUrl?: string,
  env: NodeJS.ProcessEnv = process.env
): PgConnectionConfig | null {
  const entry = rawUrl
    ? { url: rawUrl.trim(), sourceEnv: 'DATABASE_URL' }
    : getRawConnectionEntry(env);
  if (!entry.url) return null;

  let parsed: URL;
  try {
    parsed = new URL(entry.url);
  } catch {
    throw new Error('INVALID_DATABASE_URL: PostgreSQL connection URL could not be parsed.');
  }

  const host = parsed.hostname.toLowerCase();
  const port = parsed.port ? Number.parseInt(parsed.port, 10) : 5432;
  const user = decodeURIComponent(parsed.username || '');
  const password = decodeURIComponent(parsed.password || '');
  const database = decodeURIComponent(parsed.pathname.replace(/^\/+/, '') || 'postgres');
  const querySslMode = (parsed.searchParams.get('sslmode') || '').trim().toLowerCase();
  const querySslRootCert = (parsed.searchParams.get('sslrootcert') || '').trim();

  // Record & strip ALL ssl* query params so pg-connection-string cannot clobber explicit `ssl` config
  const sslParams = ['ssl', 'sslmode', 'sslrootcert', 'sslcert', 'sslkey', 'sslcrl', 'sslnegotiation', 'uselibpqcompat'];
  const strippedUrlParams: string[] = [];
  for (const param of sslParams) {
    if (parsed.searchParams.has(param)) {
      strippedUrlParams.push(param);
      parsed.searchParams.delete(param);
    }
  }

  const isLocalHost = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  const envSslToggle = (env.DATABASE_SSL || '').trim().toLowerCase();
  const envSslMode = (env.DATABASE_SSL_MODE || env.PGSSLMODE || '').trim().toLowerCase();
  const requestedDisable = envSslToggle === 'false' || envSslToggle === '0' || envSslMode === 'disable' || querySslMode === 'disable';

  const fallbackCaFile = (env.PGSSLROOTCERT || '').trim()
    || (querySslRootCert && querySslRootCert.toLowerCase() !== 'system' && fs.existsSync(querySslRootCert) ? querySslRootCert : undefined);

  const caValidation = parseAndValidateCaCertificate(
    env.DATABASE_SSL_CA,
    fallbackCaFile
  );

  // If CA was supplied in env/file, reject invalid PEM immediately with a clear error code
  if (caValidation.present && !caValidation.valid && !isLocalHost) {
    throw new Error(`CA_CERT_INVALID: DATABASE_SSL_CA failed validation (${caValidation.errorCode || 'INVALID_PEM'}).`);
  }

  let sslMode: PgConnectionConfig['sslMode'] = 'verify-full';
  let ssl: PgConnectionConfig['ssl'];

  if (requestedDisable && isLocalHost) {
    sslMode = 'disable';
    ssl = false;
  } else if (!querySslMode && !envSslMode && isLocalHost && !caValidation.present) {
    sslMode = 'disable';
    ssl = false;
  } else if ((envSslMode || querySslMode) === 'verify-ca') {
    sslMode = 'verify-ca';
    ssl = caValidation.valid && caValidation.pem
      ? { ca: caValidation.pem, rejectUnauthorized: true, checkServerIdentity: () => undefined }
      : { rejectUnauthorized: true, checkServerIdentity: () => undefined };
  } else if ((envSslMode || querySslMode) === 'require') {
    sslMode = 'require';
    ssl = caValidation.valid && caValidation.pem
      ? { ca: caValidation.pem, rejectUnauthorized: true }
      : { rejectUnauthorized: true };
  } else {
    // Default for all remote hosts (including Aiven): strict TLS verification with provided CA
    sslMode = 'verify-full';
    ssl = caValidation.valid && caValidation.pem
      ? { ca: caValidation.pem, rejectUnauthorized: true }
      : { rejectUnauthorized: true };
  }

  const provider = detectProvider(host);
  const conflictingEnvVars = findConflictingEnvVars(entry.sourceEnv, host, env);

  return {
    connectionString: parsed.toString(),
    host,
    port: Number.isFinite(port) && port > 0 ? port : 5432,
    user,
    password,
    database,
    ssl,
    sslMode,
    hasCustomCa: caValidation.valid,
    caValidation,
    sourceEnv: entry.sourceEnv,
    provider,
    conflictingEnvVars,
    strippedUrlParams,
  };
}

/**
 * Produce safe, zero-secret TLS/connection diagnostics for /api/v1/health and boot error responses.
 * Never exposes DATABASE_URL, hostnames with credentials, passwords, or certificate contents.
 */
export function getPgSafeDiagnostics(err?: unknown, env: NodeJS.ProcessEnv = process.env): PgSafeDiagnostics {
  const entry = getRawConnectionEntry(env);
  const caCheck = parseAndValidateCaCertificate(env.DATABASE_SSL_CA, env.PGSSLROOTCERT || undefined);
  const gState = getGlobalPgState();
  const base: PgSafeDiagnostics = {
    provider: 'unconfigured',
    sourceEnv: entry.sourceEnv || 'none',
    isPooled: false,
    conflictingEnvVars: [],
    strippedUrlParams: [],
    caPresent: caCheck.present,
    caPemValid: caCheck.valid,
    caFormat: caCheck.format,
    caCertCount: caCheck.certCount,
    caErrorCode: caCheck.errorCode ?? null,
    caExpiresAt: caCheck.expiresAt ?? null,
    tlsVerificationEnabled: false,
    sslMode: 'none',
    errorCode: err ? sanitizeConnectionErrorCode(err) : null,
    poolMax: resolveConfiguredPoolMax(env),
    poolTotalCount: gState.pool?.totalCount ?? 0,
    poolIdleCount: gState.pool?.idleCount ?? 0,
    poolWaitingCount: gState.pool?.waitingCount ?? 0,
    poolsCreated: gState.poolsCreated,
    deploymentVersion: getDeploymentVersion(),
    pgBundleVersion: PG_BUNDLE_VERSION,
  };

  if (!entry.url) return base;
  try {
    const cfg = resolvePgConnectionConfig(undefined, env);
    if (!cfg) return base;
    return {
      ...base,
      provider: cfg.provider,
      sourceEnv: cfg.sourceEnv,
      isPooled: isLikelyPooledConnection(cfg.sourceEnv, cfg.host, cfg.port),
      conflictingEnvVars: cfg.conflictingEnvVars,
      strippedUrlParams: cfg.strippedUrlParams,
      caPresent: cfg.caValidation.present,
      caPemValid: cfg.caValidation.valid,
      caFormat: cfg.caValidation.format,
      caCertCount: cfg.caValidation.certCount,
      caErrorCode: cfg.caValidation.errorCode ?? null,
      caExpiresAt: cfg.caValidation.expiresAt ?? null,
      tlsVerificationEnabled: Boolean(cfg.ssl && typeof cfg.ssl === 'object' && cfg.ssl.rejectUnauthorized === true),
      sslMode: cfg.sslMode,
      errorCode: err ? sanitizeConnectionErrorCode(err) : null,
    };
  } catch (resolveErr) {
    // Parse host/conflicts safely even if CA failed validation
    try {
      const parsed = new URL(entry.url);
      const host = parsed.hostname.toLowerCase();
      base.provider = detectProvider(host);
      base.isPooled = isLikelyPooledConnection(entry.sourceEnv, host, Number(parsed.port) || 5432);
      base.conflictingEnvVars = findConflictingEnvVars(entry.sourceEnv, host, env);
    } catch {
      base.errorCode = base.errorCode || 'INVALID_DATABASE_URL';
    }
    base.errorCode = base.errorCode || sanitizeConnectionErrorCode(resolveErr);
    return base;
  }
}

interface GlobalPgPoolState {
  pool: InstanceType<typeof Pool> | null;
  poolKey: string;
  schemaReady: boolean;
  schemaPromise: Promise<void> | null;
  warnedMissingRemoteCa: boolean;
  poolsCreated: number;
}

const GLOBAL_PG_KEY = '__taqvionPgPoolStateV4';

function getGlobalPgState(): GlobalPgPoolState {
  const g = globalThis as Record<string, unknown>;
  let state = g[GLOBAL_PG_KEY] as GlobalPgPoolState | undefined;
  if (!state) {
    state = {
      pool: null,
      poolKey: '',
      schemaReady: false,
      schemaPromise: null,
      warnedMissingRemoteCa: false,
      poolsCreated: 0,
    };
    g[GLOBAL_PG_KEY] = state;
  }
  return state;
}

export function isPgEnabled(): boolean {
  return Boolean(getConnectionString());
}

export function getPgPoolStats(): {
  active: boolean;
  max: number;
  totalCount: number;
  idleCount: number;
  waitingCount: number;
  poolsCreated: number;
  schemaReady: boolean;
} {
  const st = getGlobalPgState();
  return {
    active: Boolean(st.pool),
    max: resolveConfiguredPoolMax(),
    totalCount: st.pool?.totalCount ?? 0,
    idleCount: st.pool?.idleCount ?? 0,
    waitingCount: st.pool?.waitingCount ?? 0,
    poolsCreated: st.poolsCreated,
    schemaReady: st.schemaReady,
  };
}

function getPool(): InstanceType<typeof Pool> {
  const st = getGlobalPgState();
  const cfg = resolvePgConnectionConfig();
  if (!cfg) {
    throw new Error('PostgreSQL connection URL is not configured.');
  }
  const pooled = isLikelyPooledConnection(cfg.sourceEnv, cfg.host, cfg.port);
  const max = resolveConfiguredPoolMax();
  const cacheKey = JSON.stringify({
    h: cfg.host,
    p: cfg.port,
    d: cfg.database,
    u: cfg.user,
    s: cfg.sslMode,
    ca: cfg.caValidation.fingerprintPrefix || '',
    m: max,
    pl: pooled,
  });

  if (!st.pool || st.poolKey !== cacheKey) {
    if (st.pool) {
      void st.pool.end().catch(() => {});
    }
    st.poolKey = cacheKey;
    st.schemaReady = false;
    st.schemaPromise = null;

    if (cfg.ssl && typeof cfg.ssl === 'object' && !cfg.hasCustomCa && cfg.provider === 'aiven' && !st.warnedMissingRemoteCa) {
      st.warnedMissingRemoteCa = true;
      console.warn('[taqvion] Aiven PostgreSQL detected without a valid DATABASE_SSL_CA. Strict TLS verification remains enabled.');
    }

    // Pass discrete parsed fields (NO connectionString) so pg-connection-string cannot overwrite `ssl`!
    // Omit startup `statement_timeout` on pooled PgBouncer endpoints for transaction-mode compatibility.
    const poolConfig: pg.PoolConfig = {
      host: cfg.host,
      port: cfg.port,
      user: cfg.user,
      password: cfg.password,
      database: cfg.database,
      ssl: cfg.ssl,
      max,
      min: 0,
      idleTimeoutMillis: 10_000,
      connectionTimeoutMillis: 10_000,
      allowExitOnIdle: true,
      application_name: 'taqvion-hms',
    };
    if (!pooled) {
      poolConfig.statement_timeout = 15_000;
    }

    const created = new Pool(poolConfig);
    created.on('error', (err) => {
      console.error('[taqvion] idle PostgreSQL client error:', sanitizeConnectionErrorCode(err));
    });

    st.pool = created;
    st.poolsCreated += 1;
  }
  return st.pool;
}

export async function closePgPool(): Promise<void> {
  const st = getGlobalPgState();
  if (st.pool) {
    const old = st.pool;
    st.pool = null;
    st.poolKey = '';
    st.schemaReady = false;
    st.schemaPromise = null;
    await old.end().catch(() => {});
  }
}

export async function checkPgHealth(): Promise<{
  ok: boolean;
  latencyMs: number;
  host?: string;
  database?: string;
  sslMode?: string;
  hasCustomCa?: boolean;
  sourceEnv?: string;
  diagnostics: PgSafeDiagnostics;
  error?: string;
}> {
  if (!isPgEnabled()) {
    return {
      ok: false,
      latencyMs: 0,
      diagnostics: getPgSafeDiagnostics(),
      error: 'DATABASE_URL not configured.',
    };
  }
  const started = Date.now();
  try {
    const cfg = resolvePgConnectionConfig();
    if (!cfg) {
      return {
        ok: false,
        latencyMs: Date.now() - started,
        diagnostics: getPgSafeDiagnostics(),
        error: 'DATABASE_URL not configured.',
      };
    }
    const p = getPool();
    metrics.queries += 1;
    await p.query('SELECT 1 AS ok');
    return {
      ok: true,
      latencyMs: Date.now() - started,
      host: cfg.host,
      database: cfg.database,
      sslMode: cfg.sslMode,
      hasCustomCa: cfg.hasCustomCa,
      sourceEnv: cfg.sourceEnv,
      diagnostics: getPgSafeDiagnostics(),
    };
  } catch (err) {
    const diag = getPgSafeDiagnostics(err);
    return {
      ok: false,
      latencyMs: Date.now() - started,
      diagnostics: diag,
      error: diag.errorCode || 'Unable to reach PostgreSQL database.',
    };
  }
}

async function ensureSchema(): Promise<void> {
  const st = getGlobalPgState();
  if (st.schemaReady) return;
  if (st.schemaPromise) {
    await st.schemaPromise;
    return;
  }
  const p = getPool();
  st.schemaPromise = (async () => {
    metrics.queries += 1;
    await p.query(`
      CREATE TABLE IF NOT EXISTS taqvion_hms_kv (
        key TEXT PRIMARY KEY,
        value JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS taqvion_hms_meta (
        id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
        revision BIGINT NOT NULL DEFAULT 1,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        schema_version INT NOT NULL DEFAULT 11,
        audit_sequence BIGINT NOT NULL DEFAULT 0,
        meta_json JSONB NOT NULL DEFAULT '{}'::jsonb,
        creds_updated_at TIMESTAMPTZ,
        integrations_updated_at TIMESTAMPTZ,
        otp_updated_at TIMESTAMPTZ,
        demo_access_updated_at TIMESTAMPTZ
      );

      CREATE TABLE IF NOT EXISTS taqvion_hms_records (
        collection TEXT NOT NULL,
        id TEXT NOT NULL,
        tenant_id TEXT,
        revision BIGINT NOT NULL DEFAULT 1,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        deleted_at TEXT,
        payload JSONB NOT NULL,
        PRIMARY KEY (collection, id)
      );

      CREATE INDEX IF NOT EXISTS idx_taqvion_hms_records_revision
        ON taqvion_hms_records (revision);

      CREATE INDEX IF NOT EXISTS idx_taqvion_hms_records_tenant_revision
        ON taqvion_hms_records (tenant_id, revision);

      CREATE INDEX IF NOT EXISTS idx_taqvion_hms_records_collection_revision
        ON taqvion_hms_records (collection, revision);
    `);
    st.schemaReady = true;
  })();
  try {
    await st.schemaPromise;
  } finally {
    // Always clear in-flight promise so a failed attempt is never permanently cached
    st.schemaPromise = null;
  }
}

function estimateBytes(val: unknown): number {
  if (val === null || val === undefined) return 0;
  try {
    return Buffer.byteLength(typeof val === 'string' ? val : JSON.stringify(val), 'utf8');
  } catch {
    return 0;
  }
}

export function extractArrayRecordsForPg(db: Record<string, unknown>): PgRecordUpsert[] {
  const out: PgRecordUpsert[] = [];
  for (const [collection, value] of Object.entries(db)) {
    if (!Array.isArray(value)) continue;
    for (const item of value) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Record<string, unknown>;
      const id = typeof rec.id === 'string' && rec.id.trim() ? rec.id.trim() : '';
      if (!id) continue;
      const tenantId =
        collection === 'tenants'
          ? id
          : typeof rec.tenantId === 'string' && rec.tenantId.trim()
            ? rec.tenantId.trim()
            : null;
      const deletedAt = typeof rec.deletedAt === 'string' && rec.deletedAt.trim() ? rec.deletedAt : null;
      out.push({ collection, id, tenantId, deletedAt, payload: rec });
    }
  }
  return out;
}

async function batchUpsertRecords(
  client: pg.PoolClient,
  records: PgRecordUpsert[],
  revision: number
): Promise<number> {
  if (records.length === 0) return 0;
  const CHUNK_SIZE = 100;
  let bytes = 0;

  // Deduplicate within the batch by (collection, id) so ON CONFLICT never hits the same key twice
  const deduped = new Map<string, PgRecordUpsert>();
  for (const rec of records) {
    deduped.set(`${rec.collection}\0${rec.id}`, rec);
  }
  const uniqueRecords = [...deduped.values()];

  for (let i = 0; i < uniqueRecords.length; i += CHUNK_SIZE) {
    const chunk = uniqueRecords.slice(i, i + CHUNK_SIZE);
    const params: unknown[] = [];
    const tuples: string[] = [];
    for (let j = 0; j < chunk.length; j += 1) {
      const rec = chunk[j];
      const base = j * 6;
      const jsonStr = JSON.stringify(rec.payload);
      bytes += Buffer.byteLength(jsonStr, 'utf8') + rec.collection.length + rec.id.length;
      tuples.push(`($${base + 1}, $${base + 2}, $${base + 3}, $${base + 4}::bigint, NOW(), $${base + 5}, $${base + 6}::jsonb)`);
      params.push(rec.collection, rec.id, rec.tenantId, revision, rec.deletedAt, jsonStr);
    }
    metrics.queries += 1;
    await client.query(
      `INSERT INTO taqvion_hms_records (collection, id, tenant_id, revision, updated_at, deleted_at, payload)
       VALUES ${tuples.join(', ')}
       ON CONFLICT (collection, id)
       DO UPDATE SET
         tenant_id = EXCLUDED.tenant_id,
         revision = EXCLUDED.revision,
         updated_at = NOW(),
         deleted_at = EXCLUDED.deleted_at,
         payload = EXCLUDED.payload`,
      params
    );
  }

  metrics.recordUpserts += uniqueRecords.length;
  metrics.bytesWrittenEstimate += bytes;
  return bytes;
}

async function batchDeleteRecords(
  client: pg.PoolClient,
  deletes: PgRecordDelete[]
): Promise<number> {
  if (deletes.length === 0) return 0;
  const CHUNK_SIZE = 200;
  for (let i = 0; i < deletes.length; i += CHUNK_SIZE) {
    const chunk = deletes.slice(i, i + CHUNK_SIZE);
    const params: unknown[] = [];
    const tuples: string[] = [];
    for (let j = 0; j < chunk.length; j += 1) {
      const base = j * 2;
      tuples.push(`($${base + 1}, $${base + 2})`);
      params.push(chunk[j].collection, chunk[j].id);
    }
    metrics.queries += 1;
    await client.query(
      `DELETE FROM taqvion_hms_records
       WHERE (collection, id) IN (${tuples.join(', ')})`,
      params
    );
  }
  metrics.recordDeletes += deletes.length;
  return deletes.length;
}

function reconstructDbFromRows(
  schemaVersion: number,
  auditSequence: number,
  rows: { collection: string; id: string; revision: string | number; payload: Record<string, unknown> }[]
): { db: Record<string, unknown>; recordRevisions: Map<string, Map<string, number>> } {
  const db: Record<string, unknown> = {
    schemaVersion,
    auditSequence,
  };
  const recordRevisions = new Map<string, Map<string, number>>();
  for (const row of rows) {
    if (!Array.isArray(db[row.collection])) {
      db[row.collection] = [];
    }
    (db[row.collection] as Record<string, unknown>[]).push(row.payload);
    let colMap = recordRevisions.get(row.collection);
    if (!colMap) {
      colMap = new Map<string, number>();
      recordRevisions.set(row.collection, colMap);
    }
    const rev = Number(row.revision) || 1;
    colMap.set(row.id, rev);
  }
  return { db, recordRevisions };
}

/**
 * Lightweight metadata check (~150 bytes) — never reads table rows or JSONB blobs.
 */
export async function getPgMetaRevision(): Promise<{
  revision: number;
  updatedAt: string | null;
  credsUpdatedAt: string | null;
  integrationsUpdatedAt: string | null;
  otpUpdatedAt: string | null;
  demoAccessUpdatedAt: string | null;
} | null> {
  if (!isPgEnabled()) return null;
  await ensureSchema();
  metrics.queries += 1;
  metrics.metaChecks += 1;
  const res = await getPool().query<{
    revision: string | number;
    updated_at: string;
    creds_updated_at: string | null;
    integrations_updated_at: string | null;
    otp_updated_at: string | null;
    demo_access_updated_at: string | null;
  }>(
    `SELECT revision, updated_at::text AS updated_at,
            creds_updated_at::text AS creds_updated_at,
            integrations_updated_at::text AS integrations_updated_at,
            otp_updated_at::text AS otp_updated_at,
            demo_access_updated_at::text AS demo_access_updated_at
     FROM taqvion_hms_meta
     WHERE id = 1`
  );
  if (res.rows.length > 0) {
    const r = res.rows[0];
    metrics.bytesReadEstimate += 180;
    return {
      revision: Number(r.revision) || 0,
      updatedAt: r.updated_at ?? null,
      credsUpdatedAt: r.creds_updated_at ?? null,
      integrationsUpdatedAt: r.integrations_updated_at ?? null,
      otpUpdatedAt: r.otp_updated_at ?? null,
      demoAccessUpdatedAt: r.demo_access_updated_at ?? null,
    };
  }
  // Fallback check if legacy taqvion_hms_kv exists before migration
  metrics.queries += 1;
  const legacyRes = await getPool().query<{ key: string; revision: number | null; updated_at: string }>(
    `SELECT key, (value->>'revision')::int AS revision, updated_at::text AS updated_at
     FROM taqvion_hms_kv
     WHERE key IN ('meta', 'creds', 'integrations', 'otp_state', 'demo_access')`
  );
  if (legacyRes.rows.length === 0) return null;
  let revision = 0;
  let updatedAt: string | null = null;
  let credsUpdatedAt: string | null = null;
  let integrationsUpdatedAt: string | null = null;
  let otpUpdatedAt: string | null = null;
  let demoAccessUpdatedAt: string | null = null;
  for (const row of legacyRes.rows) {
    if (row.key === 'meta') {
      revision = typeof row.revision === 'number' ? row.revision : 0;
      updatedAt = row.updated_at;
    } else if (row.key === 'creds') {
      credsUpdatedAt = row.updated_at;
    } else if (row.key === 'integrations') {
      integrationsUpdatedAt = row.updated_at;
    } else if (row.key === 'otp_state') {
      otpUpdatedAt = row.updated_at;
    } else if (row.key === 'demo_access') {
      demoAccessUpdatedAt = row.updated_at;
    }
  }
  return { revision, updatedAt, credsUpdatedAt, integrationsUpdatedAt, otpUpdatedAt, demoAccessUpdatedAt };
}

/**
 * Load initial state once per serverless instance.
 * - If normalized tables exist: loads directly from `taqvion_hms_meta` + `taqvion_hms_records` + auxiliary KV rows.
 * - If only legacy `taqvion_hms_kv` exists: performs a one-time NON-DESTRUCTIVE copy into normalized tables
 *   while leaving `taqvion_hms_kv` completely untouched.
 * - If DB is brand new & empty: returns `null`.
 */
export async function loadPgInitialState(): Promise<PgInitialState | null> {
  if (!isPgEnabled()) return null;
  await ensureSchema();
  const p = getPool();

  metrics.queries += 1;
  const metaRes = await p.query<{
    revision: string | number;
    updated_at: string;
    schema_version: number;
    audit_sequence: string | number;
    meta_json: Record<string, unknown>;
    creds_updated_at: string | null;
    integrations_updated_at: string | null;
    otp_updated_at: string | null;
    demo_access_updated_at: string | null;
  }>(
    `SELECT revision, updated_at::text AS updated_at, schema_version, audit_sequence, meta_json,
            creds_updated_at::text AS creds_updated_at,
            integrations_updated_at::text AS integrations_updated_at,
            otp_updated_at::text AS otp_updated_at,
            demo_access_updated_at::text AS demo_access_updated_at
     FROM taqvion_hms_meta
     WHERE id = 1`
  );

  if (metaRes.rows.length > 0) {
    const m = metaRes.rows[0];
    metrics.fullLoads += 1;
    metrics.queries += 2;
    // Sequential queries use strictly 1 pooled connection instead of fanning out 2 concurrent TLS connections
    const recRes = await p.query<{ collection: string; id: string; revision: string | number; payload: Record<string, unknown> }>(
      `SELECT collection, id, revision, payload
       FROM taqvion_hms_records
       ORDER BY collection ASC, revision ASC`
    );
    const auxRes = await p.query<{ key: string; value: unknown }>(
      `SELECT key, value FROM taqvion_hms_kv WHERE key IN ('creds', 'integrations', 'otp_state', 'demo_access')`
    );

    const { db, recordRevisions } = reconstructDbFromRows(
      Number(m.schema_version) || 11,
      Number(m.audit_sequence) || 0,
      recRes.rows
    );

    let creds: Record<string, unknown> = {};
    let integrations: Record<string, unknown> = {};
    let otp_state: Record<string, unknown> = {};
    let demo_access: Record<string, unknown> | undefined;
    for (const row of auxRes.rows) {
      metrics.bytesReadEstimate += estimateBytes(row.value);
      if (row.key === 'creds' && row.value && typeof row.value === 'object') {
        creds = row.value as Record<string, unknown>;
      } else if (row.key === 'integrations' && row.value && typeof row.value === 'object') {
        integrations = row.value as Record<string, unknown>;
      } else if (row.key === 'otp_state' && row.value && typeof row.value === 'object') {
        otp_state = row.value as Record<string, unknown>;
      } else if (row.key === 'demo_access' && row.value && typeof row.value === 'object') {
        demo_access = row.value as Record<string, unknown>;
      }
    }
    metrics.bytesReadEstimate += estimateBytes(recRes.rows);

    const metaObj = (m.meta_json && typeof m.meta_json === 'object' ? m.meta_json : {}) as Record<string, unknown>;
    return {
      mode: 'normalized',
      db,
      meta: { ...metaObj, revision: Number(m.revision) || 1, updatedAt: m.updated_at },
      creds,
      integrations,
      otp_state,
      demo_access,
      recordRevisions,
      metaState: {
        revision: Number(m.revision) || 1,
        updatedAt: m.updated_at,
        schemaVersion: Number(m.schema_version) || 11,
        auditSequence: Number(m.audit_sequence) || 0,
        meta: metaObj,
        credsUpdatedAt: m.creds_updated_at ?? null,
        integrationsUpdatedAt: m.integrations_updated_at ?? null,
        otpUpdatedAt: m.otp_updated_at ?? null,
        demoAccessUpdatedAt: m.demo_access_updated_at ?? null,
      },
    };
  }

  // Non-destructive migration from legacy single-blob taqvion_hms_kv (leaves old rows untouched)
  const legacy = await loadPgBundle();
  if (!legacy || !legacy.db || typeof legacy.db !== 'object') {
    return null;
  }

  const legacyDb = legacy.db as Record<string, unknown>;
  const legacyMeta = (legacy.meta && typeof legacy.meta === 'object' ? legacy.meta : {}) as Record<string, unknown>;
  const initialRev = Math.max(1, Number(legacyMeta.revision) || 1);
  const schemaVersion = Number(legacyDb.schemaVersion) || 11;
  const auditSequence = Number(legacyDb.auditSequence) || 0;
  const records = extractArrayRecordsForPg(legacyDb);

  const client = await p.connect();
  let metaState: PgMetaState;
  const recordRevisions = new Map<string, Map<string, number>>();
  let txFailed = false;
  try {
    await client.query('BEGIN');
    await batchUpsertRecords(client, records, initialRev);
    metrics.queries += 1;
    const upsertMeta = await client.query<{
      updated_at: string;
      creds_updated_at: string | null;
      integrations_updated_at: string | null;
      otp_updated_at: string | null;
      demo_access_updated_at: string | null;
    }>(
      `INSERT INTO taqvion_hms_meta (
         id, revision, updated_at, schema_version, audit_sequence, meta_json,
         creds_updated_at, integrations_updated_at, otp_updated_at, demo_access_updated_at
       )
       VALUES (1, $1::bigint, NOW(), $2, $3::bigint, $4::jsonb, NOW(), NOW(), NOW(), NOW())
       ON CONFLICT (id) DO UPDATE SET
         revision = GREATEST(taqvion_hms_meta.revision, EXCLUDED.revision)
       RETURNING updated_at::text AS updated_at,
                 creds_updated_at::text AS creds_updated_at,
                 integrations_updated_at::text AS integrations_updated_at,
                 otp_updated_at::text AS otp_updated_at,
                 demo_access_updated_at::text AS demo_access_updated_at`,
      [initialRev, schemaVersion, auditSequence, JSON.stringify(legacyMeta)]
    );
    await client.query('COMMIT');
    const row = upsertMeta.rows[0];
    metaState = {
      revision: initialRev,
      updatedAt: row?.updated_at ?? new Date().toISOString(),
      schemaVersion,
      auditSequence,
      meta: legacyMeta,
      credsUpdatedAt: row?.creds_updated_at ?? null,
      integrationsUpdatedAt: row?.integrations_updated_at ?? null,
      otpUpdatedAt: row?.otp_updated_at ?? null,
      demoAccessUpdatedAt: row?.demo_access_updated_at ?? null,
    };
    for (const r of records) {
      let colMap = recordRevisions.get(r.collection);
      if (!colMap) {
        colMap = new Map<string, number>();
        recordRevisions.set(r.collection, colMap);
      }
      colMap.set(r.id, initialRev);
    }
  } catch (err) {
    txFailed = true;
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release(txFailed);
  }

  return {
    mode: 'migrated_from_kv',
    db: legacyDb,
    meta: { ...legacyMeta, revision: metaState.revision, updatedAt: metaState.updatedAt },
    creds: legacy.creds || {},
    integrations: legacy.integrations || {},
    otp_state: legacy.otp_state || {},
    demo_access: legacy.demo_access,
    recordRevisions,
    metaState,
  };
}

/**
 * Incremental pull — fetches ONLY records modified strictly after `sinceRevision`.
 */
export async function loadPgChangesSince(sinceRevision: number): Promise<PgDeltaChanges | null> {
  if (!isPgEnabled()) return null;
  await ensureSchema();
  const p = getPool();
  metrics.incrementalLoads += 1;
  metrics.queries += 2;

  // Sequential queries use strictly 1 pooled connection instead of fanning out 2 concurrent connections
  const metaRes = await p.query<{
    revision: string | number;
    updated_at: string;
    audit_sequence: string | number;
    meta_json: Record<string, unknown>;
    creds_updated_at: string | null;
    integrations_updated_at: string | null;
    otp_updated_at: string | null;
    demo_access_updated_at: string | null;
  }>(
    `SELECT revision, updated_at::text AS updated_at, audit_sequence, meta_json,
            creds_updated_at::text AS creds_updated_at,
            integrations_updated_at::text AS integrations_updated_at,
            otp_updated_at::text AS otp_updated_at,
            demo_access_updated_at::text AS demo_access_updated_at
     FROM taqvion_hms_meta WHERE id = 1`
  );
  const recRes = await p.query<{
    collection: string;
    id: string;
    tenant_id: string | null;
    revision: string | number;
    deleted_at: string | null;
    payload: Record<string, unknown>;
  }>(
    `SELECT collection, id, tenant_id, revision, deleted_at, payload
     FROM taqvion_hms_records
     WHERE revision > $1::bigint
     ORDER BY revision ASC`,
    [sinceRevision]
  );

  if (metaRes.rows.length === 0) return null;
  const m = metaRes.rows[0];
  metrics.bytesReadEstimate += estimateBytes(m.meta_json) + estimateBytes(recRes.rows);

  return {
    revision: Number(m.revision) || 0,
    updatedAt: m.updated_at,
    auditSequence: Number(m.audit_sequence) || 0,
    meta: (m.meta_json && typeof m.meta_json === 'object' ? m.meta_json : {}) as Record<string, unknown>,
    records: recRes.rows.map((r) => ({
      collection: r.collection,
      id: r.id,
      tenantId: r.tenant_id,
      revision: Number(r.revision) || 0,
      deletedAt: r.deleted_at,
      payload: r.payload,
    })),
    credsUpdatedAt: m.creds_updated_at ?? null,
    integrationsUpdatedAt: m.integrations_updated_at ?? null,
    otpUpdatedAt: m.otp_updated_at ?? null,
    demoAccessUpdatedAt: m.demo_access_updated_at ?? null,
  };
}

/**
 * Targeted single-key fetch for small auxiliary stores (`creds`, `integrations`, `otp_state`, `demo_access`).
 */
export async function loadPgAuxKey<T = Record<string, unknown>>(
  key: PgAuxKey
): Promise<{ value: T; updatedAt: string | null } | null> {
  if (!isPgEnabled()) return null;
  await ensureSchema();
  metrics.queries += 1;
  const res = await getPool().query<{ value: T; updated_at: string }>(
    `SELECT value, updated_at::text AS updated_at FROM taqvion_hms_kv WHERE key = $1`,
    [key]
  );
  if (res.rows.length === 0) return null;
  metrics.bytesReadEstimate += estimateBytes(res.rows[0].value);
  return { value: res.rows[0].value, updatedAt: res.rows[0].updated_at ?? null };
}

/**
 * Incremental transactional commit: writes ONLY changed/new/deleted records + dirty auxiliary keys.
 * Returns updated timestamps so callers never need a follow-up revision query.
 */
export async function savePgIncremental(params: {
  revision: number;
  schemaVersion: number;
  auditSequence: number;
  meta: Record<string, unknown>;
  upserts: PgRecordUpsert[];
  deletes: PgRecordDelete[];
  auxEntries: { key: PgAuxKey; value: unknown }[];
}): Promise<{
  revision: number;
  updatedAt: string;
  credsUpdatedAt: string | null;
  integrationsUpdatedAt: string | null;
  otpUpdatedAt: string | null;
  demoAccessUpdatedAt: string | null;
  upsertCount: number;
  deleteCount: number;
  bytesWritten: number;
}> {
  if (!isPgEnabled()) {
    throw new Error('PostgreSQL connection URL is not configured.');
  }
  await ensureSchema();
  const client = await getPool().connect();
  let txFailed = false;
  try {
    await client.query('BEGIN');

    // Lock meta row to serialize concurrent serverless writes and keep revision monotonic
    metrics.queries += 1;
    const locked = await client.query<{ revision: string | number }>(
      `SELECT revision FROM taqvion_hms_meta WHERE id = 1 FOR UPDATE`
    );
    const dbRev = locked.rows.length > 0 ? Number(locked.rows[0].revision) || 0 : 0;
    const effectiveRevision = Math.max(params.revision, dbRev + (params.upserts.length > 0 || params.deletes.length > 0 ? 1 : 0));

    let bytesWritten = 0;
    bytesWritten += await batchUpsertRecords(client, params.upserts, effectiveRevision);
    await batchDeleteRecords(client, params.deletes);

    const touchedKeys = new Set<PgAuxKey>();
    for (const entry of params.auxEntries) {
      touchedKeys.add(entry.key);
      const serialized = JSON.stringify(entry.value);
      bytesWritten += Buffer.byteLength(serialized, 'utf8');
      metrics.queries += 1;
      metrics.auxWrites += 1;
      await client.query(
        `INSERT INTO taqvion_hms_kv (key, value, updated_at)
         VALUES ($1, $2::jsonb, NOW())
         ON CONFLICT (key)
         DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
        [entry.key, serialized]
      );
    }

    const metaJson = JSON.stringify({ ...params.meta, revision: effectiveRevision });
    bytesWritten += Buffer.byteLength(metaJson, 'utf8');
    metrics.queries += 1;
    const metaOut = await client.query<{
      updated_at: string;
      creds_updated_at: string | null;
      integrations_updated_at: string | null;
      otp_updated_at: string | null;
      demo_access_updated_at: string | null;
    }>(
      `INSERT INTO taqvion_hms_meta (
         id, revision, updated_at, schema_version, audit_sequence, meta_json,
         creds_updated_at, integrations_updated_at, otp_updated_at, demo_access_updated_at
       )
       VALUES (
         1, $1::bigint, NOW(), $2, $3::bigint, $4::jsonb,
         CASE WHEN $5::boolean THEN NOW() ELSE NULL END,
         CASE WHEN $6::boolean THEN NOW() ELSE NULL END,
         CASE WHEN $7::boolean THEN NOW() ELSE NULL END,
         CASE WHEN $8::boolean THEN NOW() ELSE NULL END
       )
       ON CONFLICT (id)
       DO UPDATE SET
         revision = GREATEST(taqvion_hms_meta.revision, EXCLUDED.revision),
         updated_at = NOW(),
         schema_version = EXCLUDED.schema_version,
         audit_sequence = GREATEST(taqvion_hms_meta.audit_sequence, EXCLUDED.audit_sequence),
         meta_json = EXCLUDED.meta_json,
         creds_updated_at = CASE WHEN $5::boolean THEN NOW() ELSE taqvion_hms_meta.creds_updated_at END,
         integrations_updated_at = CASE WHEN $6::boolean THEN NOW() ELSE taqvion_hms_meta.integrations_updated_at END,
         otp_updated_at = CASE WHEN $7::boolean THEN NOW() ELSE taqvion_hms_meta.otp_updated_at END,
         demo_access_updated_at = CASE WHEN $8::boolean THEN NOW() ELSE taqvion_hms_meta.demo_access_updated_at END
       RETURNING updated_at::text AS updated_at,
                 creds_updated_at::text AS creds_updated_at,
                 integrations_updated_at::text AS integrations_updated_at,
                 otp_updated_at::text AS otp_updated_at,
                 demo_access_updated_at::text AS demo_access_updated_at`,
      [
        effectiveRevision,
        params.schemaVersion,
        params.auditSequence,
        metaJson,
        touchedKeys.has('creds'),
        touchedKeys.has('integrations'),
        touchedKeys.has('otp_state'),
        touchedKeys.has('demo_access'),
      ]
    );

    await client.query('COMMIT');
    metrics.bytesWrittenEstimate += bytesWritten;
    const row = metaOut.rows[0];
    return {
      revision: effectiveRevision,
      updatedAt: row?.updated_at ?? new Date().toISOString(),
      credsUpdatedAt: row?.creds_updated_at ?? null,
      integrationsUpdatedAt: row?.integrations_updated_at ?? null,
      otpUpdatedAt: row?.otp_updated_at ?? null,
      demoAccessUpdatedAt: row?.demo_access_updated_at ?? null,
      upsertCount: params.upserts.length,
      deleteCount: params.deletes.length,
      bytesWritten,
    };
  } catch (err) {
    txFailed = true;
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release(txFailed);
  }
}

/**
 * Legacy full KV read — used ONLY for one-time non-destructive migration when `taqvion_hms_meta` is empty.
 */
export async function loadPgBundle(): Promise<PgStateBundle | null> {
  if (!isPgEnabled()) return null;
  await ensureSchema();
  metrics.queries += 1;
  metrics.fullLoads += 1;
  const res = await getPool().query<{ key: string; value: unknown }>(
    `SELECT key, value FROM taqvion_hms_kv WHERE key IN ('db', 'creds', 'meta', 'integrations', 'otp_state', 'demo_access')`
  );
  if (res.rows.length === 0) return null;
  let db: unknown = null;
  let creds: Record<string, unknown> = {};
  let meta: Record<string, unknown> = {};
  let integrations: Record<string, unknown> = {};
  let otp_state: Record<string, unknown> = {};
  let demo_access: Record<string, unknown> | undefined;
  for (const row of res.rows) {
    metrics.bytesReadEstimate += estimateBytes(row.value);
    if (row.key === 'db') db = row.value;
    if (row.key === 'creds' && row.value && typeof row.value === 'object') {
      creds = row.value as Record<string, unknown>;
    }
    if (row.key === 'meta' && row.value && typeof row.value === 'object') {
      meta = row.value as Record<string, unknown>;
    }
    if (row.key === 'integrations' && row.value && typeof row.value === 'object') {
      integrations = row.value as Record<string, unknown>;
    }
    if (row.key === 'otp_state' && row.value && typeof row.value === 'object') {
      otp_state = row.value as Record<string, unknown>;
    }
    if (row.key === 'demo_access' && row.value && typeof row.value === 'object') {
      demo_access = row.value as Record<string, unknown>;
    }
  }
  if (!db) return null;
  return { db, creds, meta, integrations, otp_state, demo_access };
}

export async function loadOrCreatePgSecret(key: string, generatedValue: string): Promise<string> {
  if (!isPgEnabled()) return generatedValue;
  await ensureSchema();
  const p = getPool();
  metrics.queries += 2;
  await p.query(
    `INSERT INTO taqvion_hms_kv (key, value, updated_at)
     VALUES ($1, $2::jsonb, NOW())
     ON CONFLICT (key) DO NOTHING`,
    [key, JSON.stringify({ secret: generatedValue })]
  );
  const res = await p.query<{ value: { secret?: string } }>(
    `SELECT value FROM taqvion_hms_kv WHERE key = $1`,
    [key]
  );
  return res.rows[0]?.value?.secret || generatedValue;
}

export async function savePgEntries(
  entries: { key: PgKvKey; value: unknown }[]
): Promise<void> {
  if (!isPgEnabled() || entries.length === 0) return;
  await ensureSchema();
  const client = await getPool().connect();
  let txFailed = false;
  try {
    await client.query('BEGIN');
    for (const entry of entries) {
      const serialized = JSON.stringify(entry.value);
      metrics.queries += 1;
      metrics.bytesWrittenEstimate += Buffer.byteLength(serialized, 'utf8');
      await client.query(
        `INSERT INTO taqvion_hms_kv (key, value, updated_at)
         VALUES ($1, $2::jsonb, NOW())
         ON CONFLICT (key)
         DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
        [entry.key, serialized]
      );
    }
    await client.query('COMMIT');
  } catch (err) {
    txFailed = true;
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release(txFailed);
  }
}

/**
 * Targeted count check across key clinical/operational tables for migration verification.
 */
export async function getPgCollectionCounts(): Promise<Record<string, number>> {
  if (!isPgEnabled()) return {};
  await ensureSchema();
  metrics.queries += 1;
  const res = await getPool().query<{ collection: string; count: string }>(
    `SELECT collection, COUNT(*)::text AS count
     FROM taqvion_hms_records
     GROUP BY collection
     ORDER BY collection ASC`
  );
  const out: Record<string, number> = {};
  for (const row of res.rows) {
    out[row.collection] = Number(row.count) || 0;
  }
  return out;
}
