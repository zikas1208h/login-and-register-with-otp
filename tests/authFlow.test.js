const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const { PassThrough } = require("node:stream");
const bcrypt = require("bcryptjs");
const { createApp } = require("../app");

function createMemoryStore() {
  const users = [];
  const pendingUsers = [];
  const passwordResets = [];
  const refreshSessions = [];
  const sentOtps = [];

  function matches(doc, query) {
    if (!query) return true;
    if (query.$or) {
      return query.$or.some((sub) => matches(doc, sub));
    }
    return Object.entries(query).every(([k, v]) => {
      if (v === null) return doc[k] === null || doc[k] === undefined;
      return String(doc[k]) === String(v);
    });
  }

  function makeModel(list, opts = {}) {
    function wrap(record) {
      const obj = {
        ...record,
        async save() {
          if (opts.onSave) await opts.onSave(obj);
          const idx = list.findIndex((item) => String(item._id) === String(obj._id));
          if (idx >= 0) list[idx] = { ...obj };
          return obj;
        }
      };
      return obj;
    }

    function queryResult(found) {
      const promise = Promise.resolve(found ? wrap(found) : null);
      promise.select = () => promise;
      return promise;
    }

    return {
      findOne(query) {
        const found = list.find((d) => matches(d, query));
        return queryResult(found);
      },
      findById(id) {
        const found = list.find((d) => String(d._id) === String(id));
        return queryResult(found);
      },
      async create(data) {
        const doc = {
          _id: crypto.randomUUID(),
          createdAt: new Date(),
          ...data
        };
        if (opts.onCreate) await opts.onCreate(doc);
        list.push({ ...doc });
        return wrap(doc);
      },
      async deleteOne(query) {
        const idx = list.findIndex((d) => matches(d, query));
        if (idx >= 0) list.splice(idx, 1);
      },
      async updateMany(query, update) {
        for (const item of list) {
          if (matches(item, query) && update.$set) {
            Object.assign(item, update.$set);
          }
        }
      }
    };
  }

  const BCRYPT_HASH_REGEX = /^\$2[aby]\$\d{2}\$/;

  const User = makeModel(users, {
    async onCreate(doc) {
      if (doc.password && !BCRYPT_HASH_REGEX.test(doc.password)) {
        doc.password = await bcrypt.hash(doc.password, 4);
      }
    },
    async onSave(doc) {
      if (doc.password && !BCRYPT_HASH_REGEX.test(doc.password)) {
        doc.password = await bcrypt.hash(doc.password, 4);
      }
    }
  });
  const PendingUser = makeModel(pendingUsers);
  const PasswordReset = makeModel(passwordResets);
  const RefreshSession = makeModel(refreshSessions);

  const mailer = {
    async sendOtp(email, otp) {
      sentOtps.push({ email, otp });
      return { delivered: true };
    }
  };

  return {
    User,
    PendingUser,
    PasswordReset,
    RefreshSession,
    mailer,
    sentOtps,
    raw: { users, pendingUsers, passwordResets, refreshSessions }
  };
}

/**
 * Dispatch an HTTP request directly through the full Express pipeline in-memory
 * (body parsing, security headers, sanitization, routing, controllers, error handler).
 */
function invokeApp(app, { method = "GET", url = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const socket = new PassThrough();
    socket.remoteAddress = "127.0.0.1";

    const req = new http.IncomingMessage(socket);
    req.method = method;
    req.url = url;

    const payload =
      body === null
        ? null
        : typeof body === "string"
        ? Buffer.from(body, "utf8")
        : Buffer.from(JSON.stringify(body), "utf8");

    const normalizedHeaders = {};
    for (const [k, v] of Object.entries(headers)) {
      normalizedHeaders[k.toLowerCase()] = v;
    }
    if (payload !== null) {
      normalizedHeaders["content-type"] = normalizedHeaders["content-type"] || "application/json";
      normalizedHeaders["content-length"] = String(payload.length);
    }
    req.headers = normalizedHeaders;

    const res = new http.ServerResponse(req);
    const chunks = [];
    res.assignSocket(socket);
    res.write = (chunk) => {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      return true;
    };
    res.end = (chunk) => {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      const rawText = Buffer.concat(chunks).toString("utf8");
      const sepIndex = rawText.indexOf("\r\n\r\n");
      const text = sepIndex >= 0 && res._header ? rawText.slice(sepIndex + 4) : rawText;
      let data = text;
      try {
        data = JSON.parse(text);
      } catch {
        // leave non-JSON text as-is
      }
      resolve({ status: res.statusCode, headers: res.getHeaders(), data });
    };

    app.handle(req, res, (err) => {
      if (err) reject(err);
    });

    if (payload !== null) {
      req.push(payload);
    }
    req.push(null);
  });
}

function createTestClient(store, opts = {}) {
  const passThroughLimiter = (_req, _res, next) => next();
  const app = createApp({
    checkDb: opts.checkDb || (() => true),
    apiLimiter: passThroughLimiter,
    authDeps: {
      User: store.User,
      PendingUser: store.PendingUser,
      PasswordReset: store.PasswordReset,
      RefreshSession: store.RefreshSession,
      mailer: store.mailer,
      strictAuthLimiter: passThroughLimiter,
      otpLimiter: passThroughLimiter
    }
  });

  return {
    app,
    post(url, body, token) {
      const headers = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      return invokeApp(app, { method: "POST", url, headers, body });
    },
    get(url, token) {
      const headers = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      return invokeApp(app, { method: "GET", url, headers });
    },
    rawPost(url, rawBody) {
      return invokeApp(app, {
        method: "POST",
        url,
        headers: { "Content-Type": "application/json" },
        body: rawBody
      });
    }
  };
}

test("full auth lifecycle, security fixes, refresh rotation & password reset", async (t) => {
  const prevSecret = process.env.JWT_SECRET;
  const prevRounds = process.env.BCRYPT_ROUNDS;
  const prevEnv = process.env.NODE_ENV;

  process.env.JWT_SECRET = "integration_test_jwt_secret_32_bytes_plus";
  process.env.BCRYPT_ROUNDS = "4";
  process.env.NODE_ENV = "test";

  t.after(() => {
    process.env.JWT_SECRET = prevSecret;
    process.env.BCRYPT_ROUNDS = prevRounds;
    process.env.NODE_ENV = prevEnv;
  });

  const store = createMemoryStore();
  const client = createTestClient(store);

  // 1. Health & root checks
  const health = await client.get("/health");
  assert.equal(health.status, 200);
  assert.equal(health.data.status, "OK");

  // 2. Reject weak password & NoSQL injection object on signup
  const weakSignup = await client.post("/api/auth/signup", {
    email: "Mazen@Example.com",
    username: "mazen_dev",
    password: "123"
  });
  assert.equal(weakSignup.status, 400);

  const nosqlSignup = await client.post("/api/auth/signup", {
    email: "mazen@example.com",
    username: "mazen_dev",
    password: { $ne: "" }
  });
  assert.equal(nosqlSignup.status, 400);

  // 3. Valid signup stores PendingUser and emails OTP (no devOtp outside development)
  const signup = await client.post("/api/auth/signup", {
    email: "Mazen@Example.com",
    username: "mazen_dev",
    password: "StrongPassword1"
  });
  assert.equal(signup.status, 200);
  assert.equal(signup.data.devOtp, undefined);
  assert.equal(store.sentOtps.length, 1);
  const signupOtp = store.sentOtps[0].otp;

  // 4. Resend bypass attempt via /signup enforces cooldown (429)
  const repeatSignup = await client.post("/api/auth/signup", {
    email: "mazen@example.com",
    username: "mazen_dev",
    password: "StrongPassword1"
  });
  assert.equal(repeatSignup.status, 429);

  // 5. Brute-force OTP protection locks out after 5 wrong attempts
  for (let i = 0; i < 4; i += 1) {
    const badAttempt = await client.post("/api/auth/verify-signup", {
      email: "mazen@example.com",
      otp: "000000"
    });
    assert.equal(badAttempt.status, 400);
  }
  const fifthBad = await client.post("/api/auth/verify-signup", {
    email: "mazen@example.com",
    otp: "000000"
  });
  assert.equal(fifthBad.status, 429);

  // Even the original OTP is now invalidated until a fresh resend
  const lockedAttempt = await client.post("/api/auth/verify-signup", {
    email: "mazen@example.com",
    otp: signupOtp
  });
  assert.equal(lockedAttempt.status, 400);

  // Simulate cooldown elapsed for resend-signup-otp and complete verification
  store.raw.pendingUsers[0].lastResendAt = new Date(Date.now() - 65_000);
  const resend = await client.post("/api/auth/resend-signup-otp", { email: "mazen@example.com" });
  assert.equal(resend.status, 200);
  const freshSignupOtp = store.sentOtps[1].otp;

  const verified = await client.post("/api/auth/verify-signup", {
    email: "mazen@example.com",
    otp: freshSignupOtp
  });
  assert.equal(verified.status, 200);
  assert.ok(verified.data.accessToken);
  assert.ok(verified.data.refreshToken);

  // 6. CRITICAL REGRESSION TEST: verify-signup on already verified email MUST return 409 and NO token
  const bypassAttempt = await client.post("/api/auth/verify-signup", {
    email: "mazen@example.com",
    otp: "111111"
  });
  assert.equal(bypassAttempt.status, 409);
  assert.equal(bypassAttempt.data.token, undefined);
  assert.equal(bypassAttempt.data.accessToken, undefined);

  // 7. Login works with both username and email (verifying password was NOT double-hashed)
  const loginUsername = await client.post("/api/auth/login", {
    username: "mazen_dev",
    password: "StrongPassword1"
  });
  assert.equal(loginUsername.status, 200);
  assert.ok(loginUsername.data.accessToken);

  const loginEmail = await client.post("/api/auth/login", {
    identifier: "mazen@example.com",
    password: "StrongPassword1"
  });
  assert.equal(loginEmail.status, 200);

  // 8. Protected /me endpoint works with Bearer token and rejects missing token
  const meUnauth = await client.get("/api/auth/me");
  assert.equal(meUnauth.status, 401);

  const meOk = await client.get("/api/auth/me", loginUsername.data.accessToken);
  assert.equal(meOk.status, 200);
  assert.equal(meOk.data.user.username, "mazen_dev");

  // 9. Refresh token rotation & reuse detection
  const firstRefresh = loginUsername.data.refreshToken;
  const rotated = await client.post("/api/auth/refresh", { refreshToken: firstRefresh });
  assert.equal(rotated.status, 200);
  assert.notEqual(rotated.data.refreshToken, firstRefresh);

  // Replaying old refresh token triggers reuse detection & revokes the whole family
  const reuseAttack = await client.post("/api/auth/refresh", { refreshToken: firstRefresh });
  assert.equal(reuseAttack.status, 401);
  assert.match(reuseAttack.data.error, /reuse detected/i);

  const newestAfterReuse = await client.post("/api/auth/refresh", {
    refreshToken: rotated.data.refreshToken
  });
  assert.equal(newestAfterReuse.status, 401);

  // 10. Forgot password -> reset password revokes all active sessions
  const unknownForgot = await client.post("/api/auth/forgot-password", {
    email: "nobody@example.com"
  });
  assert.equal(unknownForgot.status, 200);

  const forgot = await client.post("/api/auth/forgot-password", {
    email: "mazen@example.com"
  });
  assert.equal(forgot.status, 200);
  const resetOtp = store.sentOtps[2].otp;

  const verifyReset = await client.post("/api/auth/verify-reset-otp", {
    email: "mazen@example.com",
    otp: resetOtp
  });
  assert.equal(verifyReset.status, 200);

  const resetRes = await client.post("/api/auth/reset-password", {
    email: "mazen@example.com",
    otp: resetOtp,
    newPassword: "NewStrongPassword2"
  });
  assert.equal(resetRes.status, 200);
  assert.ok(resetRes.data.accessToken);

  // Prior session token from loginEmail must be revoked by reset-password
  const oldSessionRefresh = await client.post("/api/auth/refresh", {
    refreshToken: loginEmail.data.refreshToken
  });
  assert.equal(oldSessionRefresh.status, 401);

  // Old password fails; new password succeeds
  const oldPassLogin = await client.post("/api/auth/login", {
    username: "mazen_dev",
    password: "StrongPassword1"
  });
  assert.equal(oldPassLogin.status, 401);

  const newPassLogin = await client.post("/api/auth/login", {
    username: "mazen_dev",
    password: "NewStrongPassword2"
  });
  assert.equal(newPassLogin.status, 200);

  // 11. Logout revokes refresh token
  const logoutRes = await client.post("/api/auth/logout", {
    refreshToken: newPassLogin.data.refreshToken
  });
  assert.equal(logoutRes.status, 200);

  const afterLogoutRefresh = await client.post("/api/auth/refresh", {
    refreshToken: newPassLogin.data.refreshToken
  });
  assert.equal(afterLogoutRefresh.status, 401);
});

test("returns 400 on malformed JSON and 404 on unknown routes", async () => {
  const store = createMemoryStore();
  const client = createTestClient(store, { checkDb: () => false });

  const healthDegraded = await client.get("/health");
  assert.equal(healthDegraded.status, 503);

  const notFound = await client.get("/api/auth/does-not-exist");
  assert.equal(notFound.status, 404);

  const badJsonRes = await client.rawPost("/api/auth/login", "{invalid json");
  assert.equal(badJsonRes.status, 400);
});
