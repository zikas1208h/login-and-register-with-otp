const test = require("node:test");
const assert = require("node:assert/strict");
const {
  generateOtp,
  hashOtp,
  verifyOtpHash,
  generateOpaqueToken,
  hashOpaqueToken
} = require("../utils/otp");

test("generateOtp produces numeric strings of expected length", () => {
  for (let i = 0; i < 25; i += 1) {
    const otp = generateOtp(6);
    assert.match(otp, /^\d{6}$/);
    const num = Number(otp);
    assert.ok(num >= 100000 && num <= 999999);
  }
  assert.throws(() => generateOtp(3), /between 4 and 10/);
});

test("hashOtp and verifyOtpHash use salted HMAC-SHA256 safely", () => {
  const secret = "test_secret_at_least_32_characters_long";
  const hashA = hashOtp("482910", secret);
  const hashB = hashOtp("482910", secret);

  assert.notEqual(hashA, hashB);
  assert.equal(verifyOtpHash("482910", hashA, secret), true);
  assert.equal(verifyOtpHash("482910", hashB, secret), true);
  assert.equal(verifyOtpHash("000000", hashA, secret), false);
  assert.equal(verifyOtpHash("482910", hashA, "wrong_secret"), false);
  assert.equal(verifyOtpHash("482910", "malformed", secret), false);
  assert.equal(verifyOtpHash("482910", "salt:not_hex_zzzz", secret), false);
  assert.equal(verifyOtpHash(482910, hashA, secret), false);
});

test("generateOpaqueToken and hashOpaqueToken produce 64-char hex digests", () => {
  const token = generateOpaqueToken();
  assert.match(token, /^[0-9a-f]{64}$/);

  const digest1 = hashOpaqueToken(token);
  const digest2 = hashOpaqueToken(token);
  assert.match(digest1, /^[0-9a-f]{64}$/);
  assert.equal(digest1, digest2);
  assert.notEqual(digest1, token);
});
