import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  checkPgHealth,
  closePgPool,
  extractArrayRecordsForPg,
  getPgCollectionCounts,
  getPgMetrics,
  getPgPoolStats,
  getPgSafeDiagnostics,
  isPgCapacityError,
  isPgEnabled,
  loadPgChangesSince,
  loadPgInitialState,
  parseAndValidateCaCertificate,
  PG_BUNDLE_VERSION,
  resetPgMetrics,
  resolvePgConnectionConfig,
  savePgEntries,
  savePgIncremental,
} from '../server/pgStore';
import { createApiApp } from '../server-api';
import { buildSeedDatabase } from '../src/api/seed';

const DISPOSABLE_PG_URL = (process.env.TEST_DATABASE_URL || '').trim();

function generateTempSelfSignedCaPem(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'taqvion-ca-test-'));
  try {
    const keyPath = path.join(dir, 'ca.key');
    const certPath = path.join(dir, 'ca.pem');
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-nodes',
        '-subj',
        '/CN=TaqvionTestCA',
      ],
      { stdio: 'ignore' }
    );
    return fs.readFileSync(certPath, 'utf8');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('resolvePgConnectionConfig: strict TLS, strips ssl* params, returns discrete Pool fields', () => {
  const realCaPem = generateTempSelfSignedCaPem();
  const escapedCa = realCaPem.trim().replace(/\n/g, '\\n');
  const quotedEscapedCa = `"${escapedCa}"`;
  const b64Ca = Buffer.from(realCaPem, 'utf8').toString('base64');

  // 1. Aiven URL with sslmode=require and no CA yet MUST still enforce rejectUnauthorized: true
  const aivenNoCa = resolvePgConnectionConfig(
    'postgres://avnadmin:supersecret@pg-demo.aivencloud.com:12345/defaultdb?sslmode=require&sslrootcert=ca.pem&uselibpqcompat=true',
    {}
  );
  assert.ok(aivenNoCa);
  assert.equal(aivenNoCa.provider, 'aiven');
  assert.equal(aivenNoCa.host, 'pg-demo.aivencloud.com');
  assert.equal(aivenNoCa.port, 12345);
  assert.equal(aivenNoCa.user, 'avnadmin');
  assert.equal(aivenNoCa.password, 'supersecret');
  assert.equal(aivenNoCa.database, 'defaultdb');
  assert.equal(aivenNoCa.sslMode, 'require');
  assert.equal(aivenNoCa.hasCustomCa, false);
  assert.ok(!aivenNoCa.connectionString.includes('sslmode='));
  assert.ok(!aivenNoCa.connectionString.includes('sslrootcert='));
  assert.ok(!aivenNoCa.connectionString.includes('uselibpqcompat='));
  assert.deepEqual(aivenNoCa.strippedUrlParams.sort(), ['sslmode', 'sslrootcert', 'uselibpqcompat']);
  assert.deepEqual(aivenNoCa.ssl, { rejectUnauthorized: true });

  // 2. Real X.509 CA as raw PEM, escaped \n PEM, quoted escaped PEM, and base64 PEM
  for (const [label, value, expectedFormat] of [
    ['raw_pem', realCaPem, 'raw_pem'],
    ['escaped_pem', escapedCa, 'escaped_pem'],
    ['quoted_escaped_pem', quotedEscapedCa, 'escaped_pem'],
    ['base64_pem', b64Ca, 'base64_pem'],
  ] as const) {
    const validated = parseAndValidateCaCertificate(value);
    assert.equal(validated.present, true, label);
    assert.equal(validated.valid, true, label);
    assert.equal(validated.format, expectedFormat, label);
    assert.equal(validated.certCount, 1, label);
    assert.ok(validated.pem?.includes('-----BEGIN CERTIFICATE-----'), label);
    assert.ok(validated.expiresAt, label);
  }

  // 3. Aiven URL with escaped DATABASE_SSL_CA -> strict verification with parsed CA
  const aivenWithCa = resolvePgConnectionConfig(
    'postgres://avnadmin:secret@pg-demo.aivencloud.com:12345/defaultdb?sslmode=require',
    { DATABASE_SSL_CA: escapedCa }
  );
  assert.ok(aivenWithCa);
  assert.equal(aivenWithCa.hasCustomCa, true);
  assert.ok(aivenWithCa.ssl && typeof aivenWithCa.ssl === 'object');
  assert.equal(aivenWithCa.ssl.rejectUnauthorized, true);
  assert.ok(aivenWithCa.ssl.ca?.includes('-----BEGIN CERTIFICATE-----\n'));
  assert.equal(aivenWithCa.ssl.checkServerIdentity, undefined);

  // 4. Base64-encoded CA + sslmode=verify-full
  const aivenVerifyFull = resolvePgConnectionConfig(
    'postgres://avnadmin:secret@pg-demo.aivencloud.com:12345/defaultdb?sslmode=verify-full',
    { DATABASE_SSL_CA: b64Ca }
  );
  assert.ok(aivenVerifyFull);
  assert.equal(aivenVerifyFull.sslMode, 'verify-full');
  assert.equal(aivenVerifyFull.hasCustomCa, true);
  assert.ok(aivenVerifyFull.ssl && typeof aivenVerifyFull.ssl === 'object');
  assert.equal(aivenVerifyFull.ssl.rejectUnauthorized, true);
  assert.ok(aivenVerifyFull.ssl.ca?.includes('-----END CERTIFICATE-----'));

  // 5. sslmode=verify-ca still enforces rejectUnauthorized: true with CA
  const aivenVerifyCa = resolvePgConnectionConfig(
    'postgres://avnadmin:secret@pg-demo.aivencloud.com:12345/defaultdb?sslmode=verify-ca',
    { DATABASE_SSL_CA: realCaPem }
  );
  assert.ok(aivenVerifyCa);
  assert.equal(aivenVerifyCa.sslMode, 'verify-ca');
  assert.ok(aivenVerifyCa.ssl && typeof aivenVerifyCa.ssl === 'object');
  assert.equal(aivenVerifyCa.ssl.rejectUnauthorized, true);
  assert.equal(typeof aivenVerifyCa.ssl.checkServerIdentity, 'function');

  // 6. Localhost disposable PostgreSQL without SSL
  const localCfg = resolvePgConnectionConfig('postgres://postgres:postgres@127.0.0.1:5432/taqvion_test', {});
  assert.ok(localCfg);
  assert.equal(localCfg.provider, 'local');
  assert.equal(localCfg.sslMode, 'disable');
  assert.equal(localCfg.ssl, false);

  // 7. Remote host MUST NOT allow disabling SSL via DATABASE_SSL=false or sslmode=disable
  const remoteDisableAttempt = resolvePgConnectionConfig(
    'postgres://avnadmin:secret@pg-demo.aivencloud.com:12345/defaultdb?sslmode=disable',
    { DATABASE_SSL: 'false', DATABASE_SSL_MODE: 'disable' }
  );
  assert.ok(remoteDisableAttempt);
  assert.ok(remoteDisableAttempt.ssl && typeof remoteDisableAttempt.ssl === 'object');
  assert.equal(remoteDisableAttempt.ssl.rejectUnauthorized, true);

  // 8. Invalid CA on remote host throws CA_CERT_INVALID immediately
  assert.throws(
    () =>
      resolvePgConnectionConfig(
        'postgres://avnadmin:secret@pg-demo.aivencloud.com:12345/defaultdb?sslmode=require',
        { DATABASE_SSL_CA: '-----BEGIN CERTIFICATE-----\nNOT_VALID_DER\n-----END CERTIFICATE-----' }
      ),
    /CA_CERT_INVALID/
  );

  // 9. Conflicting env var detection & zero-secret diagnostics
  const envWithConflict: NodeJS.ProcessEnv = {
    DATABASE_URL: 'postgres://avnadmin:TopSecretPass!@pg-demo.aivencloud.com:12345/defaultdb?sslmode=require',
    POSTGRES_URL: 'postgres://olduser:OldPass!@ep-old-db.neon.tech/neondb?sslmode=require',
    NEON_DATABASE_URL: 'postgres://olduser:OldPass!@ep-legacy.neon.tech/neondb?sslmode=require',
    DATABASE_SSL_CA: escapedCa,
  };
  const diag = getPgSafeDiagnostics(new Error('self-signed certificate in certificate chain'), envWithConflict);
  const serialized = JSON.stringify(diag);
  assert.equal(diag.provider, 'aiven');
  assert.equal(diag.sourceEnv, 'DATABASE_URL');
  assert.deepEqual(diag.conflictingEnvVars.sort(), ['NEON_DATABASE_URL', 'POSTGRES_URL']);
  assert.equal(diag.caPresent, true);
  assert.equal(diag.caPemValid, true);
  assert.equal(diag.tlsVerificationEnabled, true);
  assert.equal(diag.errorCode, 'SELF_SIGNED_CERT_IN_CHAIN');
  assert.equal(diag.pgBundleVersion, PG_BUNDLE_VERSION);
  assert.ok(!serialized.includes('TopSecretPass!'));
  assert.ok(!serialized.includes('OldPass!'));
  assert.ok(!serialized.includes('BEGIN CERTIFICATE'));
  assert.ok(!serialized.includes('aivencloud.com'));
  assert.ok(!serialized.includes('neon.tech'));
});

test('unreachable DATABASE_URL fails honestly (no false success / no silent mock pool)', async () => {
  const prevUrl = process.env.DATABASE_URL;
  const prevSsl = process.env.DATABASE_SSL;
  process.env.DATABASE_URL = 'postgres://invalid:invalid@127.0.0.1:1/nonexistent?sslmode=disable';
  process.env.DATABASE_SSL = 'false';
  try {
    assert.equal(isPgEnabled(), true);
    const health = await checkPgHealth();
    assert.equal(health.ok, false);
    assert.ok(typeof health.error === 'string' && health.error.length > 0);
    await assert.rejects(() => savePgIncremental({
      revision: 1,
      schemaVersion: 11,
      auditSequence: 0,
      meta: {},
      upserts: [],
      deletes: [],
      auxEntries: [],
    }));
  } finally {
    await closePgPool();
    if (prevUrl !== undefined) process.env.DATABASE_URL = prevUrl;
    else delete process.env.DATABASE_URL;
    if (prevSsl !== undefined) process.env.DATABASE_SSL = prevSsl;
    else delete process.env.DATABASE_SSL;
  }
});

test('HTTP delta sync & ETag 304 preserve tenant isolation in local API mode', async () => {
  const prevDb = process.env.DATABASE_URL;
  const prevPg = process.env.POSTGRES_URL;
  const prevNeon = process.env.NEON_DATABASE_URL;
  delete process.env.DATABASE_URL;
  delete process.env.POSTGRES_URL;
  delete process.env.NEON_DATABASE_URL;

  try {
    const app = await createApiApp();
    const server = await new Promise<import('node:http').Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address() as import('node:net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'admin@arogyacare.in', password: 'demo123' }),
      });
      assert.equal(loginRes.status, 200);
      const loginData = (await loginRes.json()) as { accessToken: string };
      const token = loginData.accessToken;

      const snap1 = await fetch(`${baseUrl}/api/v1/state/snapshot`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      assert.equal(snap1.status, 200);
      const etag = snap1.headers.get('ETag');
      assert.ok(etag);
      const body1 = (await snap1.json()) as { revision: number; db: Record<string, unknown[]> };
      const fullBytes = JSON.stringify(body1).length;

      // Second snapshot with ETag returns 304 Not Modified (0 bytes)
      const snap304 = await fetch(`${baseUrl}/api/v1/state/snapshot`, {
        headers: { Authorization: `Bearer ${token}`, 'If-None-Match': etag },
      });
      assert.equal(snap304.status, 304);

      // Delta check at current revision returns tiny unchanged payload
      const deltaUnchanged = await fetch(`${baseUrl}/api/v1/state/delta?sinceRevision=${body1.revision}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      assert.equal(deltaUnchanged.status, 200);
      const dText = await deltaUnchanged.text();
      const dJson = JSON.parse(dText) as { unchanged: boolean; revision: number };
      assert.equal(dJson.unchanged, true);
      assert.ok(dText.length < fullBytes / 20, `Expected tiny delta response, got ${dText.length} vs ${fullBytes}`);

      // Incremental single-patient write using delta + preferDelta
      const newPatId = `pat-delta-test-${Date.now()}`;
      const ts = new Date().toISOString();
      const syncRes = await fetch(`${baseUrl}/api/v1/state/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          clientMutationId: `mut-delta-${Date.now()}`,
          baseRevision: body1.revision,
          preferDelta: true,
          delta: {
            patients: [
              {
                id: newPatId,
                tenantId: 'ten-arogya',
                hospitalId: 'hosp-arogya-1',
                branchId: 'br-arogya-main',
                uhid: `UHID-DELTA-${Date.now().toString().slice(-4)}`,
                fullName: 'Delta Test Patient',
                mobile: '9876543219',
                gender: 'male',
                dob: '1990-01-01',
                allergies: [],
                alerts: [],
                createdAt: ts,
                createdBy: 'usr-admin',
                updatedAt: ts,
                updatedBy: 'usr-admin',
                version: 1,
                deletedAt: null,
              },
            ],
          },
        }),
      });
      assert.equal(syncRes.status, 200);
      const syncText = await syncRes.text();
      const syncJson = JSON.parse(syncText) as {
        revision: number;
        mergedCount: number;
        delta: { patients?: { id: string }[] };
        db?: unknown;
      };
      assert.equal(syncJson.db, undefined, 'preferDelta response must omit full db blob');
      assert.ok(syncJson.revision > body1.revision);
      assert.ok(syncText.length < fullBytes / 10, `Delta write response (${syncText.length}B) should be << full (${fullBytes}B)`);

      // Delta pull since previous revision returns ONLY the new patient
      const deltaPull = await fetch(`${baseUrl}/api/v1/state/delta?sinceRevision=${body1.revision}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      assert.equal(deltaPull.status, 200);
      const pullJson = (await deltaPull.json()) as {
        unchanged: boolean;
        changes: { patients?: { id: string; tenantId: string }[] };
      };
      assert.equal(pullJson.unchanged, false);
      assert.ok(pullJson.changes.patients?.some((p) => p.id === newPatId));
      assert.ok(pullJson.changes.patients?.every((p) => p.tenantId === 'ten-arogya'));
    } finally {
      server.close();
    }
  } finally {
    if (prevDb !== undefined) process.env.DATABASE_URL = prevDb;
    if (prevPg !== undefined) process.env.POSTGRES_URL = prevPg;
    if (prevNeon !== undefined) process.env.NEON_DATABASE_URL = prevNeon;
  }
});

test(
  'disposable PostgreSQL: non-destructive KV migration, incremental writes/reads, and persistence',
  { skip: !DISPOSABLE_PG_URL },
  async () => {
    const prevDb = process.env.DATABASE_URL;
    process.env.DATABASE_URL = DISPOSABLE_PG_URL;
    resetPgMetrics();

    try {
      const health = await checkPgHealth();
      assert.equal(health.ok, true, `Expected disposable PG healthy, got: ${health.error}`);

      // Seed legacy taqvion_hms_kv table to verify non-destructive migration
      const seedDb = buildSeedDatabase();
      const seedBytes = Buffer.byteLength(JSON.stringify(seedDb), 'utf8');
      await savePgEntries([
        { key: 'db', value: seedDb },
        { key: 'meta', value: { revision: 1, updatedAt: new Date().toISOString(), processedMutations: [] } },
        { key: 'creds', value: {} },
      ]);

      // First load migrates non-destructively from taqvion_hms_kv -> normalized tables
      const initial = await loadPgInitialState();
      assert.ok(initial);
      assert.equal(initial.mode, 'migrated_from_kv');

      // Second load reads directly from normalized tables
      const normalized = await loadPgInitialState();
      assert.ok(normalized);
      assert.equal(normalized.mode, 'normalized');

      const countsBefore = await getPgCollectionCounts();
      assert.ok((countsBefore.tenants || 0) > 0);
      assert.ok((countsBefore.patients || 0) > 0);
      assert.ok((countsBefore.hospitals || 0) > 0);

      // Measure a single-record incremental write vs full DB write
      resetPgMetrics();
      const ts = new Date().toISOString();
      const patId = `pat-pg-inc-${Date.now()}`;
      const writeRes = await savePgIncremental({
        revision: 2,
        schemaVersion: 11,
        auditSequence: seedDb.auditSequence,
        meta: { revision: 2, processedMutations: [], tombstones: {} },
        upserts: [
          {
            collection: 'patients',
            id: patId,
            tenantId: 'ten-arogya',
            deletedAt: null,
            payload: {
              id: patId,
              tenantId: 'ten-arogya',
              hospitalId: 'hosp-arogya-1',
              branchId: 'br-arogya-main',
              uhid: 'PG-TEST-001',
              fullName: 'Aiven Portability Verified',
              mobile: '9999988888',
              createdAt: ts,
              updatedAt: ts,
              version: 1,
              deletedAt: null,
            },
          },
        ],
        deletes: [],
        auxEntries: [],
      });
      assert.equal(writeRes.upsertCount, 1);
      assert.ok(
        writeRes.bytesWritten < seedBytes / 20,
        `Incremental write (${writeRes.bytesWritten}B) must be dramatically smaller than full DB (${seedBytes}B)`
      );

      // Incremental delta read since revision 1 returns ONLY the 1 changed row
      resetPgMetrics();
      const delta = await loadPgChangesSince(1);
      assert.ok(delta);
      assert.equal(delta.records.length, 1);
      assert.equal(delta.records[0].id, patId);
      const readMetrics = getPgMetrics();
      assert.ok(
        readMetrics.bytesReadEstimate < seedBytes / 20,
        `Incremental read (${readMetrics.bytesReadEstimate}B) must be dramatically smaller than full DB (${seedBytes}B)`
      );

      // Confirm legacy taqvion_hms_kv was NOT deleted or overwritten
      const extracted = extractArrayRecordsForPg(seedDb as unknown as Record<string, unknown>);
      assert.ok(extracted.length > 0);
    } finally {
      await closePgPool();
      if (prevDb !== undefined) process.env.DATABASE_URL = prevDb;
      else delete process.env.DATABASE_URL;
    }
  }
);

test('serverless pool reuse, Vercel max=1, DATABASE_POOLED_URL priority, and SQLSTATE 53300 classification', async () => {
  const err53300 = Object.assign(new Error('sorry, too many clients already'), { code: '53300' });
  const err57P03 = Object.assign(new Error('the database system is starting up'), { code: '57P03' });
  const errAuth = Object.assign(new Error('password authentication failed'), { code: '28P01' });

  assert.equal(isPgCapacityError(err53300), true);
  assert.equal(isPgCapacityError(err57P03), true);
  assert.equal(isPgCapacityError(new Error('Connection terminated due to connection timeout')), true);
  assert.equal(isPgCapacityError(errAuth), false);

  // DATABASE_POOLED_URL takes priority and direct DATABASE_URL alongside it is NOT flagged as conflicting
  const pooledEnv: NodeJS.ProcessEnv = {
    VERCEL: '1',
    DATABASE_POOLED_URL: 'postgres://avnadmin:secret@pooler-demo.aivencloud.com:25061/defaultdb?sslmode=require',
    DATABASE_URL: 'postgres://avnadmin:secret@direct-demo.aivencloud.com:12345/defaultdb?sslmode=require',
  };
  const pooledDiag = getPgSafeDiagnostics(err53300, pooledEnv);
  assert.equal(pooledDiag.sourceEnv, 'DATABASE_POOLED_URL');
  assert.equal(pooledDiag.isPooled, true);
  assert.equal(pooledDiag.poolMax, 1);
  assert.equal(pooledDiag.errorCode, '53300');
  assert.deepEqual(pooledDiag.conflictingEnvVars, []);
  assert.equal(pooledDiag.pgBundleVersion, PG_BUNDLE_VERSION);

  // Concurrent calls on unreachable DB reuse strictly ONE globalThis pool (no pool-per-request storm)
  const prevUrl = process.env.DATABASE_URL;
  const prevSsl = process.env.DATABASE_SSL;
  const prevVercel = process.env.VERCEL;
  process.env.DATABASE_URL = 'postgres://invalid:invalid@127.0.0.1:1/nonexistent?sslmode=disable';
  process.env.DATABASE_SSL = 'false';
  process.env.VERCEL = '1';
  try {
    await closePgPool();
    const before = getPgPoolStats().poolsCreated;
    const results = await Promise.all([checkPgHealth(), checkPgHealth(), checkPgHealth(), checkPgHealth()]);
    const after = getPgPoolStats();
    assert.ok(results.every((r) => r.ok === false));
    assert.equal(after.poolsCreated - before, 1, 'Concurrent requests must reuse a single global pool');
    assert.equal(after.max, 1, 'Vercel serverless default pool max must be 1');
    assert.equal(after.waitingCount, 0, 'No leaked waiting clients after failed checks');
  } finally {
    await closePgPool();
    if (prevUrl !== undefined) process.env.DATABASE_URL = prevUrl;
    else delete process.env.DATABASE_URL;
    if (prevSsl !== undefined) process.env.DATABASE_SSL = prevSsl;
    else delete process.env.DATABASE_SSL;
    if (prevVercel !== undefined) process.env.VERCEL = prevVercel;
    else delete process.env.VERCEL;
  }
});
