import type { IncomingMessage, ServerResponse } from 'node:http';

type ApiAppFactory = () => Promise<(req: unknown, res: unknown) => void>;
let appPromise: Promise<(req: unknown, res: unknown) => void> | null = null;

function normalizeVercelUrl(req: IncomingMessage): void {
  const raw = req.url || '/';
  if (!raw.startsWith('/api/index')) return;
  try {
    const parsed = new URL(raw, 'http://localhost');
    const forwarded = parsed.searchParams.get('__path');
    if (forwarded !== null) {
      parsed.searchParams.delete('__path');
      const rest = parsed.searchParams.toString();
      const cleanPath = forwarded.replace(/^\/+/, '');
      req.url = `/api/${cleanPath}${rest ? `?${rest}` : ''}`;
    }
  } catch {
    // keep original req.url
  }
}

type ServerMod = {
  createApiApp: ApiAppFactory;
  getPgSafeDiagnostics?: (err?: unknown) => Record<string, unknown>;
  isPgCapacityError?: (err?: unknown) => boolean;
};

let serverMod: ServerMod | null = null;
let bootCooldownUntil = 0;
let lastBootDiagnostics: Record<string, unknown> | null = null;

function isCapacityCode(code: string | undefined): boolean {
  return (
    code === '53300' ||
    code === '53400' ||
    code === '57P03' ||
    code === 'CONNECTION_TIMEOUT' ||
    code === 'ETIMEDOUT'
  );
}

function sendJsonError(
  res: ServerResponse,
  status: number,
  code: string,
  message: string,
  diagnostics?: Record<string, unknown>,
  retryAfterSeconds?: number
): void {
  if (res.headersSent) return;
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  if (retryAfterSeconds) {
    res.setHeader('Retry-After', String(retryAfterSeconds));
  }
  res.end(JSON.stringify(diagnostics ? { code, message, diagnostics } : { code, message }));
}

export default async function handler(req: IncomingMessage, res: ServerResponse): Promise<void> {
  normalizeVercelUrl(req);

  // If Vercel runtime pre-parsed JSON req.body and drained the stream, tell Express body-parser
  const maybeReq = req as IncomingMessage & { body?: unknown; _body?: boolean };
  if (maybeReq.body !== undefined && maybeReq.body !== null && maybeReq._body !== true) {
    maybeReq._body = true;
  }

  // Short cooldown after SQLSTATE 53300/capacity errors to prevent retry storms on cold/saturated databases
  if (!appPromise && bootCooldownUntil > Date.now() && lastBootDiagnostics) {
    const waitSec = Math.max(1, Math.ceil((bootCooldownUntil - Date.now()) / 1000));
    sendJsonError(
      res,
      503,
      'DATABASE_UNAVAILABLE',
      'Database is temporarily at connection capacity. Please retry shortly.',
      lastBootDiagnostics,
      waitSec
    );
    return;
  }

  let app: (req: unknown, res: unknown) => void;
  try {
    if (!appPromise) {
      appPromise = (async () => {
        const mod = (await import('./_server.mjs')) as ServerMod;
        serverMod = mod;
        return mod.createApiApp();
      })();
    }
    app = await appPromise;
    bootCooldownUntil = 0;
    lastBootDiagnostics = null;
  } catch (err) {
    appPromise = null;
    const diagnostics = serverMod?.getPgSafeDiagnostics
      ? serverMod.getPgSafeDiagnostics(err)
      : { errorCode: 'BOOT_FAILED' };
    const safeCode = typeof diagnostics.errorCode === 'string' && diagnostics.errorCode
      ? diagnostics.errorCode
      : 'BOOT_FAILED';
    const capacity = serverMod?.isPgCapacityError
      ? serverMod.isPgCapacityError(err)
      : isCapacityCode(safeCode);
    console.error('[taqvion] vercel boot error:', safeCode, capacity ? '(capacity-503)' : '');
    if (capacity) {
      bootCooldownUntil = Date.now() + 3000;
      lastBootDiagnostics = diagnostics;
      sendJsonError(
        res,
        503,
        'DATABASE_UNAVAILABLE',
        'Database is temporarily at connection capacity. Please retry shortly.',
        diagnostics,
        5
      );
      return;
    }
    sendJsonError(
      res,
      500,
      'SERVER_BOOT_ERROR',
      `Server initialization failed (${safeCode}).`,
      diagnostics
    );
    return;
  }

  return new Promise<void>((resolve, reject) => {
    res.on('finish', resolve);
    res.on('close', resolve);
    res.on('error', reject);
    app(req, res);
  });
}
