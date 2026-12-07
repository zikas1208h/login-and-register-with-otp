const crypto = require("node:crypto");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const PendingUser = require("../models/PendingUser");
const RefreshSession = require("../models/RefreshSession");
const mailer = require("../utils/mailer");
const tokenUtils = require("../utils/token");
const otpUtils = require("../utils/otp");
const { getConfig } = require("../config/env");
const { extractBearerToken } = require("../middleware/authMiddleware");
const {
  isNonEmptyString,
  normalizeEmail,
  isValidEmail,
  normalizeUsername,
  validatePassword,
  isValidOtp
} = require("../utils/validation");

// Precomputed valid bcrypt hash used to equalize timing when a user is not found.
const DUMMY_BCRYPT_HASH = "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

function formatPublicUser(user) {
  return {
    id: user._id?.toString?.() || String(user._id),
    email: user.email,
    username: user.username,
    role: user.role || "user"
  };
}

function getCooldownRemainingSeconds(lastResendAt, intervalSeconds) {
  if (!lastResendAt) return 0;
  const elapsedMs = Date.now() - new Date(lastResendAt).getTime();
  const requiredMs = intervalSeconds * 1000;
  if (elapsedMs >= requiredMs) return 0;
  return Math.ceil((requiredMs - elapsedMs) / 1000);
}

async function createRefreshSessionRecord(RefreshSessionModel, user, req, cfg) {
  const rawRefreshToken = otpUtils.generateOpaqueToken();
  const tokenHash = otpUtils.hashOpaqueToken(rawRefreshToken);
  const familyId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + cfg.refreshExpiresDays * 24 * 60 * 60 * 1000);

  await RefreshSessionModel.create({
    userId: user._id,
    tokenHash,
    familyId,
    userAgent: String(req.headers["user-agent"] || "").slice(0, 256),
    ip: String(req.ip || req.socket?.remoteAddress || "").slice(0, 64),
    expiresAt
  });

  return rawRefreshToken;
}

function createAuthController(deps = {}) {
  const UserModel = deps.User || User;
  const PendingUserModel = deps.PendingUser || PendingUser;
  const RefreshSessionModel = deps.RefreshSession || RefreshSession;
  const mailService = deps.mailer || mailer;
  const tokens = deps.tokenUtils || tokenUtils;

  // POST /api/auth/signup
  async function signup(req, res, next) {
    try {
      const cfg = getConfig();
      const { email, username, password } = req.body || {};

      const normEmail = normalizeEmail(email);
      if (!normEmail || !isValidEmail(normEmail)) {
        return res.status(400).json({ error: "A valid email address is required" });
      }

      const normUsername = normalizeUsername(username);
      if (!normUsername) {
        return res.status(400).json({
          error: "Username must be 3-30 characters using letters, numbers, '.', '_' or '-'"
        });
      }

      const passCheck = validatePassword(password);
      if (!passCheck.ok) {
        return res.status(400).json({ error: passCheck.error });
      }

      const [existingEmailUser, existingUsernameUser, pendingByEmail, pendingByUsername] =
        await Promise.all([
          UserModel.findOne({ email: normEmail }),
          UserModel.findOne({ username: normUsername }),
          PendingUserModel.findOne({ email: normEmail }),
          PendingUserModel.findOne({ username: normUsername })
        ]);

      if (existingEmailUser) {
        return res.status(409).json({ error: "Email already in use" });
      }
      if (existingUsernameUser) {
        return res.status(409).json({ error: "Username already in use" });
      }
      if (pendingByUsername && (!pendingByEmail || String(pendingByUsername._id) !== String(pendingByEmail._id))) {
        return res.status(409).json({ error: "Username already in use" });
      }

      const otp = otpUtils.generateOtp(cfg.otpLength);
      const otpHash = otpUtils.hashOtp(otp, cfg.jwtSecret);
      const otpExpires = new Date(Date.now() + cfg.otpExpMinutes * 60 * 1000);
      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
      const passwordHash = await bcrypt.hash(password, cfg.bcryptRounds);

      if (pendingByEmail) {
        if ((pendingByEmail.resendCount || 0) >= cfg.resendLimit) {
          return res.status(429).json({ error: "Resend limit reached. Please try again later." });
        }
        const waitSeconds = getCooldownRemainingSeconds(
          pendingByEmail.lastResendAt || pendingByEmail.createdAt,
          cfg.resendIntervalSeconds
        );
        if (waitSeconds > 0) {
          return res.status(429).json({ error: `Please wait ${waitSeconds}s before requesting another OTP` });
        }

        pendingByEmail.username = normUsername;
        pendingByEmail.passwordHash = passwordHash;
        pendingByEmail.otpHash = otpHash;
        pendingByEmail.otpExpires = otpExpires;
        pendingByEmail.attempts = 0;
        pendingByEmail.resendCount = (pendingByEmail.resendCount || 0) + 1;
        pendingByEmail.lastResendAt = new Date();
        pendingByEmail.expiresAt = expiresAt;
        await pendingByEmail.save();
      } else {
        await PendingUserModel.create({
          email: normEmail,
          username: normUsername,
          passwordHash,
          otpHash,
          otpExpires,
          attempts: 0,
          resendCount: 0,
          lastResendAt: new Date(),
          expiresAt
        });
      }

      await mailService.sendOtp(normEmail, otp);

      const response = {
        message: "Signup started. Check your email for the OTP.",
        expiresInMinutes: cfg.otpExpMinutes,
        emailDisabled: cfg.disableEmail,
        user: { email: normEmail, username: normUsername }
      };
      if (cfg.nodeEnv === "development") {
        response.devOtp = otp;
      }

      return res.status(200).json(response);
    } catch (err) {
      return next(err);
    }
  }

  // POST /api/auth/verify-signup
  async function verifySignup(req, res, next) {
    try {
      const cfg = getConfig();
      const { email, otp } = req.body || {};

      const normEmail = normalizeEmail(email);
      if (!normEmail || !isValidEmail(normEmail)) {
        return res.status(400).json({ error: "A valid email address is required" });
      }
      if (!isValidOtp(otp, cfg.otpLength)) {
        return res.status(400).json({ error: "A valid 6-digit OTP is required" });
      }

      // Prevent account takeover if the email is already verified
      const existingUser = await UserModel.findOne({ email: normEmail });
      if (existingUser) {
        return res.status(409).json({ error: "Account is already verified. Please log in." });
      }

      const pending = await PendingUserModel.findOne({ email: normEmail });
      if (!pending || !pending.otpHash || !pending.otpExpires) {
        return res.status(400).json({ error: "No pending signup OTP for this email" });
      }

      if (new Date(pending.otpExpires) < new Date()) {
        return res.status(400).json({ error: "Expired OTP" });
      }

      if ((pending.attempts || 0) >= cfg.otpMaxAttempts) {
        return res.status(429).json({ error: "Too many invalid OTP attempts. Request a new OTP." });
      }

      const isMatch = otpUtils.verifyOtpHash(otp, pending.otpHash, cfg.jwtSecret);
      if (!isMatch) {
        pending.attempts = (pending.attempts || 0) + 1;
        if (pending.attempts >= cfg.otpMaxAttempts) {
          pending.otpHash = null;
          pending.otpExpires = null;
          await pending.save();
          return res.status(429).json({ error: "Too many invalid OTP attempts. Request a new OTP." });
        }
        await pending.save();
        return res.status(400).json({ error: "Invalid OTP" });
      }

      const user = await UserModel.create({
        email: pending.email,
        username: pending.username,
        password: pending.passwordHash,
        emailVerified: true,
        role: "user",
        lastLoginAt: new Date()
      });

      await PendingUserModel.deleteOne({ _id: pending._id });

      const accessToken = tokens.signAccessToken(user);
      const refreshToken = await createRefreshSessionRecord(RefreshSessionModel, user, req, cfg);

      return res.status(200).json({
        message: "Signup completed",
        token: accessToken,
        accessToken,
        refreshToken,
        user: formatPublicUser(user)
      });
    } catch (err) {
      return next(err);
    }
  }

  // POST /api/auth/resend-signup-otp
  async function resendSignupOtp(req, res, next) {
    try {
      const cfg = getConfig();
      const { email } = req.body || {};

      const normEmail = normalizeEmail(email);
      if (!normEmail || !isValidEmail(normEmail)) {
        return res.status(400).json({ error: "A valid email address is required" });
      }

      const pending = await PendingUserModel.findOne({ email: normEmail });
      if (!pending) {
        return res.status(400).json({ error: "No pending signup for this email" });
      }

      if ((pending.resendCount || 0) >= cfg.resendLimit) {
        return res.status(429).json({ error: "Resend limit reached" });
      }

      const waitSeconds = getCooldownRemainingSeconds(
        pending.lastResendAt,
        cfg.resendIntervalSeconds
      );
      if (waitSeconds > 0) {
        return res.status(429).json({ error: `Please wait ${waitSeconds}s before resending` });
      }

      const otp = otpUtils.generateOtp(cfg.otpLength);
      pending.otpHash = otpUtils.hashOtp(otp, cfg.jwtSecret);
      pending.otpExpires = new Date(Date.now() + cfg.otpExpMinutes * 60 * 1000);
      pending.attempts = 0;
      pending.resendCount = (pending.resendCount || 0) + 1;
      pending.lastResendAt = new Date();
      await pending.save();

      await mailService.sendOtp(normEmail, otp);

      const response = {
        message: "OTP re-sent",
        remainingResends: Math.max(0, cfg.resendLimit - pending.resendCount),
        expiresInMinutes: cfg.otpExpMinutes,
        emailDisabled: cfg.disableEmail
      };
      if (cfg.nodeEnv === "development") {
        response.devOtp = otp;
      }

      return res.status(200).json(response);
    } catch (err) {
      return next(err);
    }
  }

  // POST /api/auth/login
  async function login(req, res, next) {
    try {
      const cfg = getConfig();
      const { username, identifier, password } = req.body || {};
      const loginId = isNonEmptyString(identifier) ? identifier : username;

      if (!isNonEmptyString(loginId) || typeof password !== "string" || password.length === 0) {
        return res.status(400).json({ error: "username/identifier and password are required" });
      }

      const trimmedId = loginId.trim();
      const user = await UserModel.findOne({
        $or: [{ username: trimmedId }, { email: trimmedId.toLowerCase() }]
      }).select("+password");

      const hashToCheck = user?.password || DUMMY_BCRYPT_HASH;
      const passwordOk = await bcrypt.compare(password, hashToCheck);

      if (!user || !passwordOk) {
        return res.status(401).json({ error: "Invalid credentials" });
      }

      if (!user.emailVerified) {
        return res.status(401).json({ error: "Invalid credentials" });
      }

      user.lastLoginAt = new Date();
      await user.save();

      const accessToken = tokens.signAccessToken(user);
      const refreshToken = await createRefreshSessionRecord(RefreshSessionModel, user, req, cfg);

      return res.status(200).json({
        message: "Login successful",
        token: accessToken,
        accessToken,
        refreshToken,
        user: formatPublicUser(user)
      });
    } catch (err) {
      return next(err);
    }
  }

  // POST /api/auth/refresh
  async function refresh(req, res, next) {
    try {
      const cfg = getConfig();
      const { refreshToken } = req.body || {};
      if (!isNonEmptyString(refreshToken)) {
        return res.status(400).json({ error: "refreshToken is required" });
      }

      const tokenHash = otpUtils.hashOpaqueToken(refreshToken.trim());
      const session = await RefreshSessionModel.findOne({ tokenHash });

      if (!session || new Date(session.expiresAt) < new Date()) {
        return res.status(401).json({ error: "Invalid or expired refresh token" });
      }

      // Reuse detection: if a rotated/revoked token is replayed, revoke the entire token family.
      if (session.revokedAt) {
        await RefreshSessionModel.updateMany(
          { familyId: session.familyId, revokedAt: null },
          { $set: { revokedAt: new Date() } }
        );
        return res.status(401).json({ error: "Refresh token reuse detected. Please log in again." });
      }

      const user = await UserModel.findById(session.userId);
      if (!user) {
        return res.status(401).json({ error: "User not found" });
      }

      const newRefreshToken = otpUtils.generateOpaqueToken();
      const newTokenHash = otpUtils.hashOpaqueToken(newRefreshToken);
      const now = new Date();

      session.revokedAt = now;
      session.replacedByHash = newTokenHash;
      await session.save();

      await RefreshSessionModel.create({
        userId: user._id,
        tokenHash: newTokenHash,
        familyId: session.familyId,
        userAgent: String(req.headers["user-agent"] || "").slice(0, 256),
        ip: String(req.ip || req.socket?.remoteAddress || "").slice(0, 64),
        expiresAt: new Date(Date.now() + cfg.refreshExpiresDays * 24 * 60 * 60 * 1000)
      });

      const accessToken = tokens.signAccessToken(user);
      return res.status(200).json({
        token: accessToken,
        accessToken,
        refreshToken: newRefreshToken
      });
    } catch (err) {
      return next(err);
    }
  }

  // POST /api/auth/logout
  async function logout(req, res, next) {
    try {
      const { refreshToken, all } = req.body || {};

      if (all === true) {
        const bearer = extractBearerToken(req);
        if (!bearer) {
          return res.status(401).json({ error: "Authorization Bearer token is required for global logout" });
        }
        try {
          const decoded = tokens.verifyAccessToken(bearer);
          await RefreshSessionModel.updateMany(
            { userId: decoded.sub, revokedAt: null },
            { $set: { revokedAt: new Date() } }
          );
          return res.status(200).json({ message: "Logged out from all sessions" });
        } catch {
          return res.status(401).json({ error: "Token is invalid or expired" });
        }
      }

      if (isNonEmptyString(refreshToken)) {
        const tokenHash = otpUtils.hashOpaqueToken(refreshToken.trim());
        await RefreshSessionModel.updateMany(
          { tokenHash, revokedAt: null },
          { $set: { revokedAt: new Date() } }
        );
      }

      return res.status(200).json({ message: "Logged out" });
    } catch (err) {
      return next(err);
    }
  }

  // GET /api/auth/me
  async function me(req, res, next) {
    try {
      const user = await UserModel.findById(req.user.id);
      if (!user) {
        return res.status(404).json({ error: "User not found" });
      }
      return res.status(200).json({
        user: {
          ...formatPublicUser(user),
          emailVerified: !!user.emailVerified,
          lastLoginAt: user.lastLoginAt || null,
          createdAt: user.createdAt || null
        }
      });
    } catch (err) {
      return next(err);
    }
  }

  return {
    signup,
    verifySignup,
    resendSignupOtp,
    login,
    refresh,
    logout,
    me
  };
}

const defaultController = createAuthController();

module.exports = {
  ...defaultController,
  createAuthController,
  getCooldownRemainingSeconds,
  createRefreshSessionRecord
};
