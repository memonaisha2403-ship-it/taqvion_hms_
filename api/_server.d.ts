declare module './_server.mjs' {
  export function createApiApp(): Promise<(req: unknown, res: unknown) => void>;
  export function getPgSafeDiagnostics(err?: unknown): Record<string, unknown>;
  export function isPgCapacityError(err?: unknown): boolean;
  export const PG_BUNDLE_VERSION: string;
}
