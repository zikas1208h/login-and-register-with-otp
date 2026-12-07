const crypto = require("node:crypto");

/**
 * Generate a cryptographically random numeric OTP of the requested length.
 */
function generateOtp(length = 6) {
  if (!Number.isInteger(length) || length < 4 || length > 10) {
    throw new Error("OTP length must be an integer between 4 and 10");
  }
  const min = 10 ** (length - 1);
  const max = 10 ** length;
  return crypto.randomInt(min, max).toString();
}

/**
 * Hash an OTP using a random 16-byte salt and HMAC-SHA256 keyed by secret.
 */
function hashOtp(otp, secret) {
  if (typeof secret !== "string" || secret.length === 0) {
    throw new Error("HMAC secret is required to hash OTP");
  }
  const salt = crypto.randomBytes(16).toString("hex");
  const digest = crypto
    .createHmac("sha256", secret)
    .update(`${salt}:${String(otp)}`)
    .digest("hex");
  return `${salt}:${digest}`;
}

/**
 * Constant-time verification of a candidate OTP against a stored `salt:digest` string.
 */
function verifyOtpHash(otp, storedHash, secret) {
  if (
    typeof otp !== "string" ||
    typeof storedHash !== "string" ||
    typeof secret !== "string" ||
    secret.length === 0
  ) {
    return false;
  }

  const parts = storedHash.split(":");
  if (parts.length !== 2) return false;

  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex || !/^[0-9a-f]+$/i.test(expectedHex)) {
    return false;
  }

  const actualHex = crypto
    .createHmac("sha256", secret)
    .update(`${salt}:${otp}`)
    .digest("hex");

  const expectedBuf = Buffer.from(expectedHex, "hex");
  const actualBuf = Buffer.from(actualHex, "hex");

  if (expectedBuf.length !== actualBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

/**
 * Generate a 256-bit cryptographically random opaque token (hex-encoded).
 */
function generateOpaqueToken() {
  return crypto.randomBytes(32).toString("hex");
}

/**
 * Compute a deterministic SHA-256 hex digest for storing opaque refresh tokens.
 */
function hashOpaqueToken(rawToken) {
  return crypto.createHash("sha256").update(String(rawToken)).digest("hex");
}

module.exports = {
  generateOtp,
  hashOtp,
  verifyOtpHash,
  generateOpaqueToken,
  hashOpaqueToken
};
