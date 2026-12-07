const User = require("../models/User");
const PasswordReset = require("../models/PasswordReset");
const RefreshSession = require("../models/RefreshSession");
const mailer = require("../utils/mailer");
const tokenUtils = require("../utils/token");
const otpUtils = require("../utils/otp");
const { getConfig } = require("../config/env");
const {
  normalizeEmail,
  isValidEmail,
  validatePassword,
  isValidOtp
} = require("../utils/validation");
const {
  getCooldownRemainingSeconds,
  createRefreshSessionRecord
} = require("./authController");

function createPasswordResetController(deps = {}) {
  const UserModel = deps.User || User;
  const PasswordResetModel = deps.PasswordReset || PasswordReset;
  const RefreshSessionModel = deps.RefreshSession || RefreshSession;
  const mailService = deps.mailer || mailer;
  const tokens = deps.tokenUtils || tokenUtils;

  // POST /api/auth/forgot-password
  async function forgotPassword(req, res, next) {
    try {
      const cfg = getConfig();
      const { email } = req.body || {};
      const normEmail = normalizeEmail(email);
      if (!normEmail || !isValidEmail(normEmail)) {
        return res.status(400).json({ error: "A valid email address is required" });
      }

      const publicResponse = {
        message: "If an account exists, an OTP has been sent to the email.",
        expiresInMinutes: cfg.otpExpMinutes,
        emailDisabled: cfg.disableEmail
      };

      const user = await UserModel.findOne({ email: normEmail });
      if (!user || !user.emailVerified) {
        return res.status(200).json(publicResponse);
      }

      const existingReset = await PasswordResetModel.findOne({ email: normEmail });
      if (existingReset) {
        if ((existingReset.resendCount || 0) >= cfg.resendLimit) {
          return res.status(429).json({ error: "Resend limit reached" });
        }
        const waitSeconds = getCooldownRemainingSeconds(
          existingReset.lastResendAt || existingReset.createdAt,
          cfg.resendIntervalSeconds
        );
        if (waitSeconds > 0) {
          return res.status(429).json({ error: `Please wait ${waitSeconds}s before resending` });
        }
      }

      const otp = otpUtils.generateOtp(cfg.otpLength);
      const otpHash = otpUtils.hashOtp(otp, cfg.jwtSecret);
      const otpExpires = new Date(Date.now() + cfg.otpExpMinutes * 60 * 1000);
      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

      if (existingReset) {
        existingReset.userId = user._id;
        existingReset.otpHash = otpHash;
        existingReset.otpExpires = otpExpires;
        existingReset.attempts = 0;
        existingReset.resendCount = (existingReset.resendCount || 0) + 1;
        existingReset.lastResendAt = new Date();
        existingReset.expiresAt = expiresAt;
        await existingReset.save();
      } else {
        await PasswordResetModel.create({
          userId: user._id,
          email: normEmail,
          otpHash,
          otpExpires,
          attempts: 0,
          resendCount: 0,
          lastResendAt: new Date(),
          expiresAt
        });
      }

      await mailService.sendOtp(normEmail, otp);

      if (cfg.nodeEnv === "development") {
        return res.status(200).json({ ...publicResponse, devOtp: otp });
      }
      return res.status(200).json(publicResponse);
    } catch (err) {
      return next(err);
    }
  }

  // POST /api/auth/verify-reset-otp
  async function verifyResetOtp(req, res, next) {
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

      const resetDoc = await PasswordResetModel.findOne({ email: normEmail });
      if (!resetDoc || !resetDoc.otpHash || !resetDoc.otpExpires) {
        return res.status(400).json({ error: "Invalid or expired OTP" });
      }
      if (new Date(resetDoc.otpExpires) < new Date()) {
        return res.status(400).json({ error: "Invalid or expired OTP" });
      }
      if ((resetDoc.attempts || 0) >= cfg.otpMaxAttempts) {
        return res.status(429).json({ error: "Too many invalid OTP attempts. Request a new OTP." });
      }

      const ok = otpUtils.verifyOtpHash(otp, resetDoc.otpHash, cfg.jwtSecret);
      if (!ok) {
        resetDoc.attempts = (resetDoc.attempts || 0) + 1;
        if (resetDoc.attempts >= cfg.otpMaxAttempts) {
          resetDoc.otpHash = null;
          resetDoc.otpExpires = null;
          await resetDoc.save();
          return res.status(429).json({ error: "Too many invalid OTP attempts. Request a new OTP." });
        }
        await resetDoc.save();
        return res.status(400).json({ error: "Invalid or expired OTP" });
      }

      return res.status(200).json({ message: "OTP valid" });
    } catch (err) {
      return next(err);
    }
  }

  // POST /api/auth/resend-reset-otp
  async function resendResetOtp(req, res, next) {
    try {
      const cfg = getConfig();
      const { email } = req.body || {};
      const normEmail = normalizeEmail(email);
      if (!normEmail || !isValidEmail(normEmail)) {
        return res.status(400).json({ error: "A valid email address is required" });
      }

      const publicResponse = {
        message: "If an account exists, a new OTP has been sent.",
        expiresInMinutes: cfg.otpExpMinutes,
        emailDisabled: cfg.disableEmail
      };

      const resetDoc = await PasswordResetModel.findOne({ email: normEmail });
      if (!resetDoc) {
        return res.status(200).json(publicResponse);
      }

      if ((resetDoc.resendCount || 0) >= cfg.resendLimit) {
        return res.status(429).json({ error: "Resend limit reached" });
      }

      const waitSeconds = getCooldownRemainingSeconds(
        resetDoc.lastResendAt,
        cfg.resendIntervalSeconds
      );
      if (waitSeconds > 0) {
        return res.status(429).json({ error: `Please wait ${waitSeconds}s before resending` });
      }

      const otp = otpUtils.generateOtp(cfg.otpLength);
      resetDoc.otpHash = otpUtils.hashOtp(otp, cfg.jwtSecret);
      resetDoc.otpExpires = new Date(Date.now() + cfg.otpExpMinutes * 60 * 1000);
      resetDoc.attempts = 0;
      resetDoc.resendCount = (resetDoc.resendCount || 0) + 1;
      resetDoc.lastResendAt = new Date();
      await resetDoc.save();

      await mailService.sendOtp(normEmail, otp);

      const response = {
        message: "OTP re-sent",
        remainingResends: Math.max(0, cfg.resendLimit - resetDoc.resendCount),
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

  // POST /api/auth/reset-password
  async function resetPassword(req, res, next) {
    try {
      const cfg = getConfig();
      const { email, otp, newPassword } = req.body || {};

      const normEmail = normalizeEmail(email);
      if (!normEmail || !isValidEmail(normEmail)) {
        return res.status(400).json({ error: "A valid email address is required" });
      }
      if (!isValidOtp(otp, cfg.otpLength)) {
        return res.status(400).json({ error: "A valid 6-digit OTP is required" });
      }
      const passCheck = validatePassword(newPassword);
      if (!passCheck.ok) {
        return res.status(400).json({ error: passCheck.error });
      }

      const resetDoc = await PasswordResetModel.findOne({ email: normEmail });
      if (!resetDoc || !resetDoc.otpHash || !resetDoc.otpExpires) {
        return res.status(400).json({ error: "Invalid or expired OTP" });
      }
      if (new Date(resetDoc.otpExpires) < new Date()) {
        return res.status(400).json({ error: "Invalid or expired OTP" });
      }
      if ((resetDoc.attempts || 0) >= cfg.otpMaxAttempts) {
        return res.status(429).json({ error: "Too many invalid OTP attempts. Request a new OTP." });
      }

      const ok = otpUtils.verifyOtpHash(otp, resetDoc.otpHash, cfg.jwtSecret);
      if (!ok) {
        resetDoc.attempts = (resetDoc.attempts || 0) + 1;
        if (resetDoc.attempts >= cfg.otpMaxAttempts) {
          resetDoc.otpHash = null;
          resetDoc.otpExpires = null;
          await resetDoc.save();
          return res.status(429).json({ error: "Too many invalid OTP attempts. Request a new OTP." });
        }
        await resetDoc.save();
        return res.status(400).json({ error: "Invalid or expired OTP" });
      }

      const user = await UserModel.findById(resetDoc.userId);
      if (!user) {
        return res.status(400).json({ error: "Invalid or expired OTP" });
      }

      user.password = newPassword;
      user.lastLoginAt = new Date();
      await user.save();

      await PasswordResetModel.deleteOne({ _id: resetDoc._id });

      // Revoke all active refresh sessions so stolen tokens cannot survive a password reset.
      await RefreshSessionModel.updateMany(
        { userId: user._id, revokedAt: null },
        { $set: { revokedAt: new Date() } }
      );

      const accessToken = tokens.signAccessToken(user);
      const refreshToken = await createRefreshSessionRecord(RefreshSessionModel, user, req, cfg);

      return res.status(200).json({
        message: "Password reset successful",
        token: accessToken,
        accessToken,
        refreshToken,
        user: {
          id: user._id?.toString?.() || String(user._id),
          email: user.email,
          username: user.username,
          role: user.role || "user"
        }
      });
    } catch (err) {
      return next(err);
    }
  }

  return {
    forgotPassword,
    verifyResetOtp,
    resendResetOtp,
    resetPassword
  };
}

const defaultResetController = createPasswordResetController();

module.exports = {
  ...defaultResetController,
  createPasswordResetController
};
