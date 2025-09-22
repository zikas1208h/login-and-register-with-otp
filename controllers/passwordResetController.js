const bcrypt = require("bcryptjs");
const User = require("../models/User");
const { sendOtp } = require("../utils/mailer");
const { signAccessToken } = require("../utils/token");

const {
  NODE_ENV,
  DISABLE_EMAIL,
  DEBUG_RESET // set to "1" to log debug for reset flow
} = process.env;

// Settings
const RESET_OTP_LENGTH = 6;
const RESET_OTP_EXP_MINUTES = 10;
const RESET_RESEND_LIMIT = 5;
const RESET_RESEND_INTERVAL_SECONDS = 60;

function dbg(...args) {
  if (DEBUG_RESET === "1") console.log("[RESET DEBUG]", ...args);
}

function generateOtp() {
  const min = Math.pow(10, RESET_OTP_LENGTH - 1);
  const max = Math.pow(10, RESET_OTP_LENGTH) - 1;
  return Math.floor(min + Math.random() * (max - min + 1)).toString();
}

function normalizeEmail(e) {
  return String(e || "").toLowerCase().trim();
}

// POST /api/auth/forgot-password
// Body: { email }
async function forgotPassword(req, res) {
  dbg("Forgot-password body:", req.body);
  try {
    const { email } = req.body || {};
    if (!email) return res.status(400).json({ error: "email is required" });

    const normEmail = normalizeEmail(email);
    const user = await User.findOne({ email: normEmail });

    // Always respond 200 to avoid user enumeration
    const publicResponse = {
      message: "If an account exists, an OTP has been sent to the email.",
      expiresInMinutes: RESET_OTP_EXP_MINUTES,
      emailDisabled: DISABLE_EMAIL === "1"
    };

    if (!user) {
      return res.status(200).json(publicResponse);
    }

    const otp = generateOtp();
    const otpHash = await bcrypt.hash(otp, 10);

    user.resetOtpHash = otpHash;
    user.resetOtpExpires = new Date(Date.now() + RESET_OTP_EXP_MINUTES * 60 * 1000);
    user.resetResendCount = 0;
    user.resetLastResendAt = null;
    await user.save();

    console.log(`[RESET] Sending reset OTP to ${normEmail} (DISABLE_EMAIL=${DISABLE_EMAIL || "undefined"}, NODE_ENV=${NODE_ENV || "undefined"})`);
    try {
      await sendOtp(normEmail, otp);
      console.log("[RESET] sendOtp completed for forgot-password");
    } catch (mailErr) {
      console.error("Reset email send failed:", mailErr.message);
    }

    if (NODE_ENV === "development") {
      return res.status(200).json({ ...publicResponse, devOtp: otp });
    }
    return res.status(200).json(publicResponse);
  } catch (err) {
    console.error("Forgot-password error:", err);
    return res.status(500).json({ error: "Server error (forgot-password)" });
  }
}

// POST /api/auth/verify-reset-otp
// Body: { email, otp }
async function verifyResetOtp(req, res) {
  dbg("Verify-reset-otp body:", req.body);
  try {
    const { email, otp } = req.body || {};
    if (!email || !otp) {
      return res.status(400).json({ error: "email and otp are required" });
    }

    const normEmail = normalizeEmail(email);
    const user = await User.findOne({ email: normEmail }).select("+resetOtpHash +resetOtpExpires");
    if (!user || !user.resetOtpHash || !user.resetOtpExpires) {
      return res.status(400).json({ error: "Invalid or expired OTP" });
    }
    if (user.resetOtpExpires < new Date()) {
      return res.status(400).json({ error: "Invalid or expired OTP" });
    }

    const ok = await bcrypt.compare(String(otp), user.resetOtpHash);
    if (!ok) return res.status(400).json({ error: "Invalid or expired OTP" });

    return res.json({ message: "OTP valid" });
  } catch (err) {
    console.error("Verify-reset-otp error:", err);
    return res.status(500).json({ error: "Server error (verify-reset-otp)" });
  }
}

// POST /api/auth/resend-reset-otp
// Body: { email }
async function resendResetOtp(req, res) {
  dbg("Resend-reset-otp body:", req.body);
  try {
    const { email } = req.body || {};
    if (!email) return res.status(400).json({ error: "email is required" });

    const normEmail = normalizeEmail(email);
    const user = await User.findOne({ email: normEmail });
    // Avoid enumeration: always 200
    const publicResponse = {
      message: "If an account exists, a new OTP has been sent.",
      expiresInMinutes: RESET_OTP_EXP_MINUTES,
      emailDisabled: DISABLE_EMAIL === "1"
    };
    if (!user) return res.status(200).json(publicResponse);

    // Rate limiting
    if ((user.resetResendCount || 0) >= RESET_RESEND_LIMIT) {
      return res.status(429).json({ error: "Resend limit reached" });
    }
    const now = Date.now();
    if (user.resetLastResendAt && now - user.resetLastResendAt.getTime() < RESET_RESEND_INTERVAL_SECONDS * 1000) {
      const wait = Math.ceil(
        (RESET_RESEND_INTERVAL_SECONDS * 1000 - (now - user.resetLastResendAt.getTime())) / 1000
      );
      return res.status(429).json({ error: `Please wait ${wait}s before resending` });
    }

    const otp = generateOtp();
    const otpHash = await bcrypt.hash(otp, 10);

    user.resetOtpHash = otpHash;
    user.resetOtpExpires = new Date(Date.now() + RESET_OTP_EXP_MINUTES * 60 * 1000);
    user.resetResendCount = (user.resetResendCount || 0) + 1;
    user.resetLastResendAt = new Date();
    await user.save();

    console.log(`[RESET] Resending reset OTP to ${normEmail} (DISABLE_EMAIL=${DISABLE_EMAIL || "undefined"}, NODE_ENV=${NODE_ENV || "undefined"})`);
    try {
      await sendOtp(normEmail, otp);
      console.log("[RESET] sendOtp completed for resend-reset-otp");
    } catch (mailErr) {
      console.error("Resend reset email failed:", mailErr.message);
    }

    const response = {
      message: "OTP re-sent",
      remainingResends: Math.max(0, RESET_RESEND_LIMIT - (user.resetResendCount || 0)),
      expiresInMinutes: RESET_OTP_EXP_MINUTES,
      emailDisabled: DISABLE_EMAIL === "1"
    };
    if (NODE_ENV === "development") response.devOtp = otp;

    return res.status(200).json(response);
  } catch (err) {
    console.error("Resend-reset-otp error:", err);
    return res.status(500).json({ error: "Server error (resend-reset-otp)" });
  }
}

// POST /api/auth/reset-password
// Body: { email, otp, newPassword }
async function resetPassword(req, res) {
  dbg("Reset-password body:", { ...req.body, otp: req.body?.otp ? "***" : undefined, newPassword: req.body?.newPassword ? "***" : undefined });
  try {
    const { email, otp, newPassword } = req.body || {};
    if (!email || !otp || !newPassword) {
      return res.status(400).json({ error: "email, otp and newPassword are required" });
    }

    if (String(newPassword).length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters" });
    }

    const normEmail = normalizeEmail(email);
    const user = await User.findOne({ email: normEmail }).select("+resetOtpHash +resetOtpExpires");
    if (!user || !user.resetOtpHash || !user.resetOtpExpires) {
      return res.status(400).json({ error: "Invalid or expired OTP" });
    }
    if (user.resetOtpExpires < new Date()) {
      return res.status(400).json({ error: "Invalid or expired OTP" });
    }

    const ok = await bcrypt.compare(String(otp), user.resetOtpHash);
    if (!ok) return res.status(400).json({ error: "Invalid or expired OTP" });

    // Set new password (pre-save hook will hash it)
    user.password = newPassword;
    // Clear reset OTP state
    user.resetOtpHash = undefined;
    user.resetOtpExpires = undefined;
    user.resetResendCount = 0;
    user.resetLastResendAt = null;
    await user.save();

    const token = signAccessToken(user);
    return res.json({
      message: "Password reset successful",
      token,
      user: { id: user._id, email: user.email, username: user.username, role: user.role }
    });
  } catch (err) {
    console.error("Reset-password error:", err);
    return res.status(500).json({ error: "Server error (reset-password)" });
  }
}

module.exports = {
  forgotPassword,
  verifyResetOtp,
  resendResetOtp,
  resetPassword
};