/**
 * Controlled Founder-only password reset script.
 *
 * Reads FOUNDER_EMAIL (defaults to taqvion91@gmail.com) and FOUNDER_INITIAL_PASSWORD
 * EXCLUSIVELY from process.env. Never hardcodes, accepts via CLI args, or prints passwords,
 * salts, or hashes. Updates ONLY the single Founder record (`usr-founder-super`) and leaves
 * every other user, demo account, hospital, and credential completely untouched.
 *
 * Usage:
 *   FOUNDER_INITIAL_PASSWORD="..." npx tsx scripts/reset_founder_password.ts
 */
import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  closePgPool,
  isPgEnabled,
  loadPgAuxKey,
  loadPgInitialState,
  savePgIncremental,
} from '../server/pgStore';

const FOUNDER_USER_ID = 'usr-founder-super';

function normalizeEnvValue(raw: string | undefined): string {
  if (typeof raw !== 'string') return '';
  let value = raw.trim();
  if (
    value.length >= 2 &&
    ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))
  ) {
    value = value.slice(1, -1).trim();
  }
  return value;
}

function hashPasswordScrypt(password: string): { salt: string; hash: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

function writeFileAtomic(targetPath: string, content: string): void {
  const resolved = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmpPath = `${resolved}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpPath, resolved);
}

async function main(): Promise<void> {
  const founderEmail = (normalizeEnvValue(process.env.FOUNDER_EMAIL) || 'taqvion91@gmail.com').toLowerCase();
  const newPassword = normalizeEnvValue(process.env.FOUNDER_INITIAL_PASSWORD);
  const requireChange = ['true', '1', 'yes'].includes(
    normalizeEnvValue(process.env.FOUNDER_REQUIRE_PASSWORD_CHANGE).toLowerCase()
  );

  if (newPassword.length < 8) {
    console.error('[reset-founder] FOUNDER_INITIAL_PASSWORD must be set in env (minimum 8 characters).');
    process.exitCode = 1;
    return;
  }

  const ts = new Date().toISOString();
  const { salt, hash } = hashPasswordScrypt(newPassword);
  const newCredEntry = {
    userId: FOUNDER_USER_ID,
    email: founderEmail,
    salt,
    hash,
    source: 'env' as const,
    updatedAt: ts,
  };

  if (isPgEnabled()) {
    try {
      const initial = await loadPgInitialState();
      if (!initial) {
        console.error('[reset-founder] PostgreSQL database is empty; boot the app once before resetting Founder.');
        process.exitCode = 1;
        return;
      }
      const existingCreds = ((await loadPgAuxKey<Record<string, unknown>>('creds'))?.value || initial.creds || {}) as Record<
        string,
        unknown
      >;
      const updatedCreds = {
        ...existingCreds,
        [FOUNDER_USER_ID]: newCredEntry,
      };

      const dbUsers = Array.isArray((initial.db as { users?: unknown }).users)
        ? ((initial.db as { users: Record<string, unknown>[] }).users)
        : [];
      const founder = dbUsers.find((u) => u && u.id === FOUNDER_USER_ID);
      if (!founder) {
        console.error(`[reset-founder] Target Founder user ${FOUNDER_USER_ID} not found in PostgreSQL.`);
        process.exitCode = 1;
        return;
      }

      const updatedFounder: Record<string, unknown> = {
        ...founder,
        email: founderEmail,
        isSuperAdmin: true,
        isActive: true,
        isDemoAccount: false,
        deletedAt: null,
        passwordDemo: '__SERVER_MANAGED__',
        passwordResetRequired: requireChange,
        lastPasswordResetAt: ts,
        updatedAt: ts,
        version: (typeof founder.version === 'number' ? founder.version : 1) + 1,
      };

      await savePgIncremental({
        revision: initial.metaState.revision + 1,
        schemaVersion: initial.metaState.schemaVersion,
        auditSequence: initial.metaState.auditSequence,
        meta: initial.metaState.meta,
        upserts: [
          {
            collection: 'users',
            id: FOUNDER_USER_ID,
            tenantId: 'platform',
            deletedAt: null,
            payload: updatedFounder,
          },
        ],
        deletes: [],
        auxEntries: [{ key: 'creds', value: updatedCreds }],
      });

      console.log(
        JSON.stringify({
          ok: true,
          mode: 'postgresql',
          userId: FOUNDER_USER_ID,
          email: founderEmail,
          passwordResetRequired: requireChange,
          updatedAt: ts,
        })
      );
    } finally {
      await closePgPool();
    }
    return;
  }

  // Local disk mode (.data/)
  const dataDir = path.resolve(process.cwd(), '.data');
  const credsFile = path.join(dataDir, 'taqvion_server_creds.json');
  const dbFile = path.join(dataDir, 'taqvion_server_db.json');

  if (!fs.existsSync(credsFile) || !fs.existsSync(dbFile)) {
    console.error('[reset-founder] Local .data store not found.');
    process.exitCode = 1;
    return;
  }

  const creds = JSON.parse(fs.readFileSync(credsFile, 'utf8')) as Record<string, unknown>;
  const db = JSON.parse(fs.readFileSync(dbFile, 'utf8')) as { users: Record<string, unknown>[] };
  const founder = Array.isArray(db.users) ? db.users.find((u) => u && u.id === FOUNDER_USER_ID) : undefined;
  if (!founder) {
    console.error(`[reset-founder] Target Founder user ${FOUNDER_USER_ID} not found in local store.`);
    process.exitCode = 1;
    return;
  }

  creds[FOUNDER_USER_ID] = newCredEntry;
  writeFileAtomic(credsFile, JSON.stringify(creds, null, 2));

  founder.email = founderEmail;
  founder.isSuperAdmin = true;
  founder.isActive = true;
  founder.isDemoAccount = false;
  founder.deletedAt = null;
  founder.passwordDemo = '__SERVER_MANAGED__';
  founder.passwordResetRequired = requireChange;
  founder.lastPasswordResetAt = ts;
  founder.updatedAt = ts;
  founder.version = (typeof founder.version === 'number' ? founder.version : 1) + 1;
  writeFileAtomic(dbFile, JSON.stringify(db));

  console.log(
    JSON.stringify({
      ok: true,
      mode: 'local-disk',
      userId: FOUNDER_USER_ID,
      email: founderEmail,
      passwordResetRequired: requireChange,
      updatedAt: ts,
    })
  );
}

main().catch((err) => {
  console.error('[reset-founder] Failed:', err instanceof Error ? err.message : 'UNKNOWN_ERROR');
  process.exitCode = 1;
});
