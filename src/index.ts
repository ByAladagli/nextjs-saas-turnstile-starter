import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export type Role = "ADMIN" | "STAFF" | "CUSTOMER";
export type Permission = "users:read" | "users:write" | "billing:manage" | "projects:read" | "audit:read";

const ROLE_PERMISSIONS: Record<Role, Permission[]> = {
  ADMIN: ["users:read", "users:write", "billing:manage", "projects:read", "audit:read"],
  STAFF: ["users:read", "projects:read", "audit:read"],
  CUSTOMER: ["projects:read"],
};

export function hasPermission(role: Role, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role]?.includes(permission) ?? false;
}

export class SlidingWindowRateLimiter {
  private readonly hits = new Map<string, number[]>();

  public allow(key: string, maxRequests: number, windowMs: number, now = Date.now()): boolean {
    const cutoff = now - windowMs;
    const recent = (this.hits.get(key) ?? []).filter((ts) => ts > cutoff);
    if (recent.length >= maxRequests) {
      this.hits.set(key, recent);
      return false;
    }
    recent.push(now);
    this.hits.set(key, recent);
    return true;
  }
}

export function createCsrfToken(sessionId: string, secret: string): string {
  const nonce = randomBytes(16).toString("hex");
  const sig = createHmac("sha256", secret).update(`${sessionId}.${nonce}`).digest("hex");
  return `${nonce}.${sig}`;
}

export function verifyCsrfToken(sessionId: string, token: string | undefined, secret: string): boolean {
  if (!token || !token.includes(".")) return false;
  const [nonce, sig] = token.split(".", 2);
  if (!nonce || !sig) return false;
  const expected = createHmac("sha256", secret).update(`${sessionId}.${nonce}`).digest("hex");
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function verifyTurnstile(params: {
  token: string;
  secretKey: string;
  remoteIp?: string;
  fetcher?: typeof fetch;
}): Promise<boolean> {
  const { token, secretKey, remoteIp, fetcher = fetch } = params;
  if (!token || token.trim().length < 10) return false;
  const body = new URLSearchParams({ secret: secretKey, response: token.trim() });
  if (remoteIp) body.set("remoteip", remoteIp);

  const res = await fetcher("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  if (!res.ok) return false;
  const json = (await res.json()) as { success?: boolean };
  return json.success === true;
}

export function buildNextSecurityCsp(extraFrameSrc: string[] = []): string {
  const frames = ["'self'", "https://challenges.cloudflare.com", ...extraFrameSrc].join(" ");
  return [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "connect-src 'self' https://challenges.cloudflare.com",
    `frame-src ${frames}`,
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "object-src 'none'",
  ].join("; ");
}
