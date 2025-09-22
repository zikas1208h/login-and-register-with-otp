const bcrypt = require("bcryptjs");
const User = require("../models/User");
const { sendOtp } = require("../utils/mailer");
const { signAccessToken } = require("../utils/token");

const { NODE_ENV, DISABLE_EMAIL, DEBUG_SIGNUP } = process.env;

// ----- Settings for signup OTP flow -----
const SIGNUP_OTP_LENGTH = 6;
const SIGNUP_OTP_EXP_MINUTES = 10;
const SIGNUP_RESEND_LIMIT = 5;
const SIGNUP_RESEND_INTERVAL_SECONDS = 60;

// ----- Helpers -----
function dbg(...args) {
  if (DEBUG_SIGNUP === "1") console.log("[AUTH DEBUG]", ...args);
}

function generateOtp() {
  const min = Math.pow(10, SIGNUP_OTP_LENGTH - 1);
  const max = Math.pow(10, SIGNUP_OTP_LENGTH) - 1;
  return Math.floor(min + Math.random() * (max - min + 1)).toString();
}

function normalizeEmail(e) {
  return String(e || "").toLowerCase().trim();
}

// ========== Controllers ==========

// POST /api/auth/signup
// Body: { email, username, password }
async function signup(req, res) {
  dbg("Signup body:", { ...req.body, password: req.body?.password ? "***" : undefined });
  try {
    const { email, username, password } = req.body || {};
    if (!email || !username || !password) {
      return res.status(400).json({ error: "email, username and password are required" });
    }

    const normEmail = normalizeEmail(email);
    const rawUsername = String(username); // use exactly what frontend sends

    // Uniqueness checks
    const [byEmail, byUsername] = await Promise.all([
      User.findOne({ email: normEmail }),
      User.findOne({ username: rawUsername })
    ]);

    if (byUsername && (!byEmail || String(byUsername._id) !== String(byEmail._id))) {
      return res.status(400).json({ error: "Username already in use" });
    }

    const otp = generateOtp();
    const otpExpires = new Date(Date.now() + SIGNUP_OTP_EXP_MINUTES * 60 * 1000);

    let user;
    if (byEmail) {
      if (byEmail.emailVerified) {
        return res.status(400).json({ error: "Email already in use" });
      }
      byEmail.username = rawUsername;
      byEmail.password = password; // pre-save hook hashes
      byEmail.signupOtp = otp;
      byEmail.signupOtpExpires = otpExpires;
      byEmail.signupResendCount = 0;
      byEmail.signupLastResendAt = null;
      await byEmail.save();
      user = byEmail;
      dbg("Updated pending signup for:", normEmail);
    } else {
      user = await User.create({
        email: normEmail,
        username: rawUsername,
        password, // pre-save hook hashes
        emailVerified: false,
        signupOtp: otp,
        signupOtpExpires: otpExpires,
        signupResendCount: 0,
        signupLastResendAt: null
      });
      dbg("Created new pending signup for:", normEmail);
    }

    // SEND OTP
    console.log(`[AUTH] Sending signup OTP to ${normEmail} (DISABLE_EMAIL=${DISABLE_EMAIL || "undefined"}, NODE_ENV=${NODE_ENV || "undefined"})`);
    try {
      await sendOtp(normEmail, otp);
      console.log("[AUTH] sendOtp completed for signup");
    } catch (mailErr) {
      console.error("Signup email send failed:", mailErr.message);
    }

    const response = {
      message: "Signup started. Check your email for the OTP.",
      expiresInMinutes: SIGNUP_OTP_EXP_MINUTES,
      emailDisabled: DISABLE_EMAIL === "1",
      user: { id: user._id, email: user.email, username: user.username }
    };
    if (NODE_ENV === "development") response.devOtp = otp;

    return res.status(200).json(response);
  } catch (err) {
    if (err?.code === 11000) {
      const field = Object.keys(err.keyPattern || {})[0] || "field";
      return res.status(400).json({ error: `${field} already in use` });
    }
    console.error("Signup error:", err);
    return res.status(500).json({ error: "Server error (signup)" });
  }
}

// POST /api/auth/verify-signup
// Body: { email, otp }
async function verifySignup(req, res) {
  dbg("Verify-signup body:", req.body);
  try {
    const { email, otp } = req.body || {};
    if (!email || !otp) {
      return res.status(400).json({ error: "email and otp are required" });
    }

    const normEmail = normalizeEmail(email);
    const user = await User.findOne({ email: normEmail })
      .select("+signupOtp +signupOtpExpires");

    if (!user) return res.status(400).json({ error: "Invalid request" });

    if (user.emailVerified) {
      const token = signAccessToken(user);
      return res.json({
        message: "Already verified",
        token,
        user: { id: user._id, email: user.email, username: user.username, role: user.role }
      });
    }

    if (!user.signupOtp || !user.signupOtpExpires) {
      return res.status(400).json({ error: "No OTP pending for this email" });
    }
    if (String(user.signupOtp) !== String(otp)) {
      return res.status(400).json({ error: "Invalid OTP" });
    }
    if (user.signupOtpExpires < new Date()) {
      return res.status(400).json({ error: "Expired OTP" });
    }

    user.emailVerified = true;
    user.signupOtp = undefined;
    user.signupOtpExpires = undefined;
    user.signupResendCount = 0;
    user.signupLastResendAt = null;
    await user.save();

    const token = signAccessToken(user);
    return res.json({
      message: "Signup completed",
      token,
      user: { id: user._id, email: user.email, username: user.username, role: user.role }
    });
  } catch (err) {
    console.error("Verify-signup error:", err);
    return res.status(500).json({ error: "Server error (verify-signup)" });
  }
}

// POST /api/auth/resend-signup-otp
// Body: { email }
async function resendSignupOtp(req, res) {
  dbg("Resend-signup-otp body:", req.body);
  try {
    const { email } = req.body || {};
    if (!email) return res.status(400).json({ error: "Email required" });

    const normEmail = normalizeEmail(email);
    const user = await User.findOne({ email: normEmail })
      .select("+signupResendCount +signupLastResendAt +signupOtp +signupOtpExpires");

    if (!user || user.emailVerified) {
      return res.status(400).json({ error: "No pending signup for this email" });
    }

    // Rate limiting
    if ((user.signupResendCount || 0) >= SIGNUP_RESEND_LIMIT) {
      return res.status(429).json({ error: "Resend limit reached" });
    }
    const now = Date.now();
    if (user.signupLastResendAt && now - user.signupLastResendAt.getTime() < SIGNUP_RESEND_INTERVAL_SECONDS * 1000) {
      const wait = Math.ceil(
        (SIGNUP_RESEND_INTERVAL_SECONDS * 1000 - (now - user.signupLastResendAt.getTime())) / 1000
      );
      return res.status(429).json({ error: `Please wait ${wait}s before resending` });
    }

    // New OTP
    const otp = generateOtp();
    user.signupOtp = otp;
    user.signupOtpExpires = new Date(Date.now() + SIGNUP_OTP_EXP_MINUTES * 60 * 1000);
    user.signupResendCount = (user.signupResendCount || 0) + 1;
    user.signupLastResendAt = new Date();
    await user.save();

    // SEND OTP
    console.log(`[AUTH] Resending signup OTP to ${normEmail} (DISABLE_EMAIL=${DISABLE_EMAIL || "undefined"}, NODE_ENV=${NODE_ENV || "undefined"})`);
    try {
      await sendOtp(normEmail, otp);
      console.log("[AUTH] sendOtp completed for resend-signup-otp");
    } catch (mailErr) {
      console.error("Resend signup email failed:", mailErr.message);
    }

    const response = {
      message: "OTP re-sent",
      remainingResends: Math.max(0, SIGNUP_RESEND_LIMIT - (user.signupResendCount || 0)),
      expiresInMinutes: SIGNUP_OTP_EXP_MINUTES,
      emailDisabled: DISABLE_EMAIL === "1"
    };
    if (NODE_ENV === "development") response.devOtp = otp;

    return res.json(response);
  } catch (err) {
    console.error("Resend-signup-otp error:", err);
    return res.status(500).json({ error: "Server error (resend-signup-otp)" });
  }
}

// POST /api/auth/login
// Body: { username, password }
async function login(req, res) {
  dbg("Login body:", { ...req.body, password: req.body?.password ? "***" : undefined });
  try {
    const { username, password } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ error: "username and password are required" });
    }

    const rawUsername = String(username); // use as-is
    // Because password has select:false in the model, explicitly include it here:
    const user = await User.findOne({ username: rawUsername }).select("+password");
    if (!user) return res.status(400).json({ error: "Invalid username or password" });

    if (!user.emailVerified) {
      return res.status(403).json({ error: "Email not verified. Complete signup with OTP." });
    }

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).json({ error: "Invalid username or password" });

    const token = signAccessToken(user);
    return res.json({
      message: "Login successful",
      token,
      user: { id: user._id, email: user.email, username: user.username, role: user.role }
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ error: "Server error (login)" });
  }
}

module.exports = {
  signup,
  verifySignup,
  resendSignupOtp,
  login
};