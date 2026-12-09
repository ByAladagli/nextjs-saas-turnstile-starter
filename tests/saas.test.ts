import test from "node:test";
import assert from "node:assert/strict";
import {
  hasPermission,
  SlidingWindowRateLimiter,
  createCsrfToken,
  verifyCsrfToken,
  verifyTurnstile,
  buildNextSecurityCsp,
} from "../dist/index.js";

test("RBAC enforces role permissions accurately", () => {
  assert.equal(hasPermission("ADMIN", "billing:manage"), true);
  assert.equal(hasPermission("STAFF", "billing:manage"), false);
  assert.equal(hasPermission("CUSTOMER", "projects:read"), true);
});

test("SlidingWindowRateLimiter blocks bursts beyond limit", () => {
  const rl = new SlidingWindowRateLimiter();
  assert.equal(rl.allow("ip:1.1.1.1", 2, 10_000, 1000), true);
  assert.equal(rl.allow("ip:1.1.1.1", 2, 10_000, 2000), true);
  assert.equal(rl.allow("ip:1.1.1.1", 2, 10_000, 3000), false);
  assert.equal(rl.allow("ip:1.1.1.1", 2, 10_000, 12000), true);
});

test("CSRF HMAC tokens verify valid session and reject tampering", () => {
  const tok = createCsrfToken("sess_1", "secret_key");
  assert.equal(verifyCsrfToken("sess_1", tok, "secret_key"), true);
  assert.equal(verifyCsrfToken("sess_2", tok, "secret_key"), false);
});

test("verifyTurnstile validates Cloudflare siteverify response", async () => {
  const ok = await verifyTurnstile({
    token: "valid_turnstile_token_12345",
    secretKey: "cf_secret",
    fetcher: async () => new Response(JSON.stringify({ success: true }), { status: 200 }),
  });
  assert.equal(ok, true);

  const fail = await verifyTurnstile({
    token: "short",
    secretKey: "cf_secret",
    fetcher: async () => new Response(JSON.stringify({ success: true }), { status: 200 }),
  });
  assert.equal(fail, false);
});

test("buildNextSecurityCsp includes Turnstile and frame-ancestors none", () => {
  const csp = buildNextSecurityCsp();
  assert.ok(csp.includes("https://challenges.cloudflare.com"));
  assert.ok(csp.includes("frame-ancestors 'none'"));
});
