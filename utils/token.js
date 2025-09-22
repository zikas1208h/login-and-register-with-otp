const jwt = require("jsonwebtoken");

const { JWT_SECRET = "dev_secret_change_me", JWT_EXPIRES_IN = "15m" } = process.env;

// Only include non-sensitive claims in the token
function buildClaims(user) {
  return {
    sub: user._id?.toString?.() || String(user._id),
    username: user.username,
    email: user.email,
    role: user.role || "user",
    emailVerified: !!user.emailVerified
    // Never include password or OTP fields
  };
}

function signAccessToken(user, options = {}) {
  const payload = buildClaims(user);
  return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN, ...options });
}

module.exports = { signAccessToken };