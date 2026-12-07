const test = require("node:test");
const assert = require("node:assert/strict");
const {
  normalizeEmail,
  isValidEmail,
  normalizeUsername,
  validatePassword,
  isValidOtp
} = require("../utils/validation");

test("normalizeEmail and isValidEmail validate and normalize strictly", () => {
  assert.equal(normalizeEmail("  Mazen.Dev@Example.COM "), "mazen.dev@example.com");
  assert.equal(normalizeEmail({ $ne: "" }), null);
  assert.equal(normalizeEmail("   "), null);

  assert.equal(isValidEmail("mazen@example.com"), true);
  assert.equal(isValidEmail("bad-email"), false);
  assert.equal(isValidEmail("bad@domain"), false);
  assert.equal(isValidEmail(12345), false);
});

test("normalizeUsername enforces 3-30 safe characters", () => {
  assert.equal(normalizeUsername("  mazen_dev-01.a "), "mazen_dev-01.a");
  assert.equal(normalizeUsername("ab"), null);
  assert.equal(normalizeUsername("a".repeat(31)), null);
  assert.equal(normalizeUsername("bad user"), null);
  assert.equal(normalizeUsername("bad$user"), null);
  assert.equal(normalizeUsername({ $gt: "" }), null);
});

test("validatePassword enforces length and alphanumeric policy", () => {
  assert.equal(validatePassword("Pass1234").ok, true);
  assert.equal(validatePassword("short1a").ok, false);
  assert.equal(validatePassword("onlyletters").ok, false);
  assert.equal(validatePassword("12345678").ok, false);
  assert.equal(validatePassword({ $ne: "" }).ok, false);
});

test("isValidOtp requires exact digit string", () => {
  assert.equal(isValidOtp("123456"), true);
  assert.equal(isValidOtp("12345"), false);
  assert.equal(isValidOtp("12345a"), false);
  assert.equal(isValidOtp(123456), false);
});
