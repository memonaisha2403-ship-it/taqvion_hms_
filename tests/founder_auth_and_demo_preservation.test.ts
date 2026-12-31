import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const REPO_ROOT = path.resolve(process.cwd());
const SERVER_API_ENTRY = path.join(REPO_ROOT, 'server-api.ts');

async function runIsolatedTestScript(
  tmpDir: string,
  env: Record<string, string | undefined>,
  script: string
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const tsxBin = path.join(REPO_ROOT, 'node_modules', '.bin', 'tsx');
    const child = spawn(tsxBin, ['-e', script], {
      cwd: tmpDir,
      env: {
        ...process.env,
        NODE_PATH: path.join(REPO_ROOT, 'node_modules'),
        DATABASE_URL: '',
        POSTGRES_URL: '',
        POSTGRES_PRISMA_URL: '',
        NEON_DATABASE_URL: '',
        ...env,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += String(d); });
    child.stderr.on('data', (d) => { stderr += String(d); });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve({ stdout, stderr });
      else reject(new Error(`Isolated script exited with ${code}\nSTDOUT: ${stdout}\nSTDERR: ${stderr}`));
    });
  });
}

test('Founder login works via FOUNDER_INITIAL_PASSWORD and FOUNDER_FORCE_PASSWORD_RESET while ArogyaCare demo accounts stay unchanged', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'taqvion-founder-isolated-'));
  try {
    const script = `
      import assert from 'node:assert/strict';
      import crypto from 'node:crypto';
      import fs from 'node:fs';
      import path from 'node:path';
      import { createApiApp } from ${JSON.stringify(SERVER_API_ENTRY)};

      const initialPw = 'SynthFounder!9876';
      const inAppPw = 'InAppChanged!789';
      const resetPw = 'ResetFounder!456';

      async function main() {
      const app = await createApiApp();
      const server = await new Promise((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
      });
      const baseUrl = 'http://127.0.0.1:' + server.address().port;
      const credsFile = path.resolve('.data/taqvion_server_creds.json');
      const dbFile = path.resolve('.data/taqvion_server_db.json');

      const hashNonFounder = () => {
        const c = JSON.parse(fs.readFileSync(credsFile, 'utf8'));
        const nf = Object.fromEntries(Object.entries(c).filter(([k]) => k !== 'usr-founder-super').sort());
        return crypto.createHash('sha256').update(JSON.stringify(nf)).digest('hex');
      };

      const nonFounderBefore = hashNonFounder();

      // 1. Founder with correct FOUNDER_INITIAL_PASSWORD succeeds directly (no forced reset page)
      const okRes = await fetch(baseUrl + '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'taqvion91@gmail.com', password: initialPw }),
      });
      assert.equal(okRes.status, 200);
      const okData = await okRes.json();
      assert.equal(okData.session.userId, 'usr-founder-super');
      assert.equal(okData.session.isSuperAdmin, true);
      assert.equal(okData.session.activeRoleCode, 'super_admin');
      assert.equal(okData.session.passwordResetRequired, false);
      assert.ok(Array.isArray(okData.session.permissions) && okData.session.permissions.length > 0);

      // 2. Founder with wrong password is rejected
      const badRes = await fetch(baseUrl + '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'taqvion91@gmail.com', password: 'WrongPassword123!' }),
      });
      assert.equal(badRes.status, 401);

      // 3. Single Founder record only (no duplicates)
      const dbJson = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
      const founders = dbJson.users.filter((u) => u.id === 'usr-founder-super' || u.isSuperAdmin || (u.email || '').toLowerCase() === 'taqvion91@gmail.com');
      assert.equal(founders.length, 1);

      // 4. Change password in-app (source becomes 'changed')
      const chRes = await fetch(baseUrl + '/api/v1/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + okData.accessToken },
        body: JSON.stringify({ currentPassword: initialPw, newPassword: inAppPw }),
      });
      assert.equal(chRes.status, 200);

      // 5. Without FOUNDER_FORCE_PASSWORD_RESET, changing FOUNDER_INITIAL_PASSWORD does NOT overwrite 'changed'
      process.env.FOUNDER_INITIAL_PASSWORD = resetPw;
      delete process.env.FOUNDER_FORCE_PASSWORD_RESET;
      const noForceRes = await fetch(baseUrl + '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'taqvion91@gmail.com', password: resetPw }),
      });
      assert.equal(noForceRes.status, 401);

      // 6. With FOUNDER_FORCE_PASSWORD_RESET=true, ONLY Founder hash updates
      process.env.FOUNDER_FORCE_PASSWORD_RESET = 'true';
      const forceRes = await fetch(baseUrl + '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'taqvion91@gmail.com', password: resetPw }),
      });
      assert.equal(forceRes.status, 200);
      const forceData = await forceRes.json();
      assert.equal(forceData.session.isSuperAdmin, true);
      assert.equal(forceData.session.passwordResetRequired, false);

      // Old password is now rejected
      const oldRes = await fetch(baseUrl + '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'taqvion91@gmail.com', password: inAppPw }),
      });
      assert.equal(oldRes.status, 401);

      // 7. Existing ArogyaCare demo accounts remain untouched with demo123 and non-superadmin
      for (const email of [
        'admin@arogyacare.in',
        'owner@arogyacare.in',
        'doctor@arogyacare.in',
        'reception@arogyacare.in',
      ]) {
        const demoRes = await fetch(baseUrl + '/api/v1/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password: 'demo123' }),
        });
        assert.equal(demoRes.status, 200, email);
        const demoData = await demoRes.json();
        assert.equal(demoData.session.isSuperAdmin, false);
        assert.equal(demoData.session.tenantId, 'ten-arogya');
      }

      // 8. Bit-for-bit proof that no non-Founder credential changed
      assert.equal(hashNonFounder(), nonFounderBefore);

      await new Promise((resolve) => server.close(() => resolve()));
      console.log('ISOLATED_FOUNDER_TEST_OK');
      }
      main().catch((err) => { console.error(err); process.exit(1); });
    `;

    const { stdout } = await runIsolatedTestScript(
      tmpDir,
      {
        FOUNDER_EMAIL: 'taqvion91@gmail.com',
        FOUNDER_INITIAL_PASSWORD: 'SynthFounder!9876',
        FOUNDER_FORCE_PASSWORD_RESET: undefined,
        FOUNDER_REQUIRE_PASSWORD_CHANGE: undefined,
      },
      script
    );
    assert.ok(stdout.includes('ISOLATED_FOUNDER_TEST_OK'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
