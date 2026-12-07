const jwt = require("jsonwebtoken");
const { getConfig } = require("../config/env");

/**
 * Build non-sensitive JWT claims for an authenticated user.
 */
function buildClaims(user) {
  return {
    sub: user._id?.toString?.() || String(user._id),
    username: user.username,
    email: user.email,
    role: user.role || "user",
    emailVerified: !!user.emailVerified,
    type: "access"
  };
}

function signAccessToken(user, options = {}) {
  const { jwtSecret, jwtExpiresIn } = getConfig();
  if (!jwtSecret) {
    throw new Error("JWT_SECRET is not configured");
  }
  const payload = buildClaims(user);
  return jwt.sign(payload, jwtSecret, { expiresIn: jwtExpiresIn, ...options });
}

function verifyAccessToken(token) {
  const { jwtSecret } = getConfig();
  if (!jwtSecret) {
    throw new Error("JWT_SECRET is not configured");
  }
  const decoded = jwt.verify(token, jwtSecret);
  if (!decoded || decoded.type !== "access" || !decoded.sub) {
    throw new Error("Invalid access token claims");
  }
  return decoded;
}

module.exports = { buildClaims, signAccessToken, verifyAccessToken };
