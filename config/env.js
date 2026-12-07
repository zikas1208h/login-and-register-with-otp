/**
 * Centralized runtime environment configuration and boot validation.
 */

function getConfig() {
  return {
    nodeEnv: process.env.NODE_ENV || "development",
    port: Number(process.env.PORT || 5000),
    mongoUri: process.env.MONGO_URI || "",
    jwtSecret: process.env.JWT_SECRET || "",
    jwtExpiresIn: process.env.JWT_EXPIRES_IN || "15m",
    refreshExpiresDays: Number(process.env.REFRESH_TOKEN_EXPIRES_DAYS || 7),
    frontendUrl: process.env.FRONTEND_URL || "",
    disableEmail: process.env.DISABLE_EMAIL === "1",
    otpLength: 6,
    otpExpMinutes: 10,
    otpMaxAttempts: 5,
    resendLimit: 5,
    resendIntervalSeconds: 60,
    bcryptRounds: Number(process.env.BCRYPT_ROUNDS || 12)
  };
}

function validateBootEnv() {
  const cfg = getConfig();
  if (!cfg.mongoUri) {
    throw new Error("Missing required environment variable: MONGO_URI");
  }
  if (!cfg.jwtSecret) {
    throw new Error("Missing required environment variable: JWT_SECRET");
  }
  if (cfg.nodeEnv === "production" && cfg.jwtSecret.length < 32) {
    throw new Error("JWT_SECRET must be at least 32 characters in production");
  }
  return cfg;
}

module.exports = { getConfig, validateBootEnv };
