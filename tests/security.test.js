const test = require("node:test");
const assert = require("node:assert/strict");
const { validateBootEnv } = require("../config/env");
const { sanitizeValue, sanitizeNoSql, securityHeaders } = require("../middleware/security");
const { createRateLimiter } = require("../middleware/rateLimit");
const { signAccessToken } = require("../utils/token");
const protect = require("../middleware/authMiddleware");

test("validateBootEnv enforces required env vars and production secret length", () => {
  const prev = { ...process.env };
  try {
    delete process.env.MONGO_URI;
    delete process.env.JWT_SECRET;
    assert.throws(() => validateBootEnv(), /MONGO_URI/);

    process.env.MONGO_URI = "mongodb://localhost:27017/test";
    assert.throws(() => validateBootEnv(), /JWT_SECRET/);

    process.env.NODE_ENV = "production";
    process.env.JWT_SECRET = "too_short";
    assert.throws(() => validateBootEnv(), /at least 32 characters/);

    process.env.JWT_SECRET = "a_very_secure_production_secret_key_32chars";
    const cfg = validateBootEnv();
    assert.equal(cfg.nodeEnv, "production");
  } finally {
    process.env = prev;
  }
});

test("sanitizeNoSql strips $ operators, dotted keys, and prototype keys", () => {
  const input = {
    email: "user@example.com",
    password: { $ne: "" },
    "profile.role": "admin",
    nested: [{ $gt: 0, safe: "ok" }]
  };
  const cleaned = sanitizeValue(input);
  assert.deepEqual(cleaned, {
    email: "user@example.com",
    password: {},
    nested: [{ safe: "ok" }]
  });

  const req = { body: input, query: { "a.b": "1", page: "2" }, params: { id: "1" } };
  let nextCalled = false;
  sanitizeNoSql(req, {}, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, true);
  assert.deepEqual(req.query, { page: "2" });
});

test("securityHeaders sets defensive headers and HSTS in production", () => {
  const prevEnv = process.env.NODE_ENV;
  try {
    process.env.NODE_ENV = "production";
    const headers = {};
    const res = { setHeader: (k, v) => { headers[k] = v; } };
    securityHeaders({}, res, () => {});
    assert.equal(headers["X-Content-Type-Options"], "nosniff");
    assert.equal(headers["X-Frame-Options"], "DENY");
    assert.ok(headers["Strict-Transport-Security"]);
  } finally {
    process.env.NODE_ENV = prevEnv;
  }
});

test("createRateLimiter sets headers and returns 429 when limit exceeded", () => {
  const limiter = createRateLimiter({ windowMs: 60_000, max: 2, message: "Slow down" });
  const callLimiter = () => {
    const headers = {};
    let status = 200;
    let body = null;
    let nextCalled = false;
    const req = { ip: "127.0.0.1" };
    const res = {
      setHeader: (k, v) => { headers[k] = v; },
      status: (code) => {
        status = code;
        return { json: (data) => { body = data; } };
      }
    };
    limiter(req, res, () => { nextCalled = true; });
    return { headers, status, body, nextCalled };
  };

  assert.equal(callLimiter().nextCalled, true);
  assert.equal(callLimiter().nextCalled, true);
  const third = callLimiter();
  assert.equal(third.nextCalled, false);
  assert.equal(third.status, 429);
  assert.equal(third.body.error, "Slow down");
  assert.ok(third.headers["Retry-After"]);
});

test("protect middleware requires Bearer token and populates req.user.id from sub", () => {
  const prevSecret = process.env.JWT_SECRET;
  process.env.JWT_SECRET = "unit_test_secret_32_characters_minimum";
  try {
    const token = signAccessToken({
      _id: "user_123",
      username: "mazen",
      email: "mazen@example.com",
      role: "user",
      emailVerified: true
    });

    const reqValid = { headers: { authorization: `Bearer ${token}` } };
    let nextOk = false;
    const resStub = { status: () => ({ json: () => {} }) };
    protect(reqValid, resStub, () => { nextOk = true; });

    assert.equal(nextOk, true);
    assert.equal(reqValid.user.id, "user_123");
    assert.equal(reqValid.user.username, "mazen");

    // Non-Bearer scheme should be rejected
    let rejectedStatus = 0;
    protect(
      { headers: { authorization: token } },
      { status: (c) => { rejectedStatus = c; return { json: () => {} }; } },
      () => {}
    );
    assert.equal(rejectedStatus, 401);
  } finally {
    process.env.JWT_SECRET = prevSecret;
  }
});
