const fs = require("node:fs");

let nodemailerLoaded = false;
let nodemailer;
try {
  nodemailer = require("nodemailer");
  nodemailerLoaded = true;
} catch {
  nodemailerLoaded = false;
}

let cachedTransporter = null;
let cachedSignature = "";

function parseBool(v, defaultVal = false) {
  if (v === undefined) return defaultVal;
  const s = String(v).trim().toLowerCase();
  return s === "1" || s === "true" || s === "yes" || s === "on";
}

function getSmtpConfig() {
  const {
    SMTP_HOST,
    SMTP_PORT,
    SMTP_USER,
    SMTP_PASS,
    SMTP_SECURE,
    SMTP_IGNORE_TLS,
    SMTP_REQUIRE_TLS,
    SMTP_ALLOW_SELF_SIGNED,
    SMTP_TLS_REJECT_UNAUTHORIZED,
    SMTP_CA_FILE,
    SMTP_CA_BASE64,
    MAIL_FROM
  } = process.env;

  const missing = [];
  if (!SMTP_HOST) missing.push("SMTP_HOST");
  if (!SMTP_USER) missing.push("SMTP_USER");
  if (!SMTP_PASS) missing.push("SMTP_PASS");

  const port = Number(SMTP_PORT || 587);
  const secureDefault = String(port) === "465";
  const secure = parseBool(SMTP_SECURE, secureDefault);

  const tls = {};
  const allowSelfSigned =
    parseBool(SMTP_ALLOW_SELF_SIGNED, false) ||
    String(SMTP_TLS_REJECT_UNAUTHORIZED) === "0";

  if (allowSelfSigned) {
    tls.rejectUnauthorized = false;
  }

  if (SMTP_CA_FILE) {
    try {
      tls.ca = fs.readFileSync(SMTP_CA_FILE);
    } catch (e) {
      console.warn(`[MAILER] Failed to read SMTP_CA_FILE (${SMTP_CA_FILE}): ${e.message}`);
    }
  } else if (SMTP_CA_BASE64) {
    try {
      tls.ca = Buffer.from(SMTP_CA_BASE64, "base64").toString("utf8");
    } catch (e) {
      console.warn("[MAILER] Failed to parse SMTP_CA_BASE64:", e.message);
    }
  }

  const transportOpts = {
    pool: true,
    host: SMTP_HOST,
    port,
    secure,
    auth: { user: SMTP_USER, pass: SMTP_PASS },
    ignoreTLS: parseBool(SMTP_IGNORE_TLS, false),
    requireTLS: parseBool(SMTP_REQUIRE_TLS, false),
    tls
  };

  const meta = {
    from: MAIL_FROM || SMTP_USER,
    allowSelfSigned,
    secure,
    ignoreTLS: transportOpts.ignoreTLS,
    requireTLS: transportOpts.requireTLS,
    hasCA: !!(transportOpts.tls && (transportOpts.tls.ca?.length || transportOpts.tls.ca))
  };

  return { transportOpts, missing, meta };
}

function getPooledTransporter(transportOpts) {
  const sig = JSON.stringify({
    host: transportOpts.host,
    port: transportOpts.port,
    secure: transportOpts.secure,
    user: transportOpts.auth?.user,
    ignoreTLS: transportOpts.ignoreTLS,
    requireTLS: transportOpts.requireTLS,
    rejectUnauthorized: transportOpts.tls?.rejectUnauthorized
  });

  if (cachedTransporter && cachedSignature === sig) {
    return cachedTransporter;
  }

  if (cachedTransporter && typeof cachedTransporter.close === "function") {
    cachedTransporter.close();
  }

  cachedTransporter = nodemailer.createTransport(transportOpts);
  cachedSignature = sig;
  return cachedTransporter;
}

function canUseRealEmail() {
  const { DISABLE_EMAIL } = process.env;
  const { missing } = getSmtpConfig();

  if (DISABLE_EMAIL === "1") return { ok: false, reason: "DISABLE_EMAIL=1" };
  if (!nodemailerLoaded) return { ok: false, reason: "nodemailer not installed" };
  if (missing.length) return { ok: false, reason: `missing SMTP vars: ${missing.join(", ")}` };

  return { ok: true };
}

function logNonProdOtp(email, otp, reason) {
  const nodeEnv = process.env.NODE_ENV || "development";
  if (nodeEnv === "production") {
    console.warn(`[MAILER] Email skipped/failed for ${email} (${reason}); OTP suppressed in production.`);
    return;
  }
  console.log(`[MAILER] OTP for ${email}: ${otp} [dev-fallback: ${reason}, NODE_ENV=${nodeEnv}]`);
}

async function sendOtp(email, otp) {
  const can = canUseRealEmail();
  if (!can.ok) {
    logNonProdOtp(email, otp, can.reason);
    return { delivered: false, reason: can.reason };
  }

  const { transportOpts, meta } = getSmtpConfig();
  const transporter = getPooledTransporter(transportOpts);

  try {
    await transporter.sendMail({
      from: meta.from,
      to: email,
      subject: "Your Verification Code",
      text: `Your one-time verification code is: ${otp}. It expires in 10 minutes.`,
      html: `<p>Your one-time verification code is: <b>${otp}</b></p><p>It expires in 10 minutes.</p>`
    });
    return { delivered: true };
  } catch (err) {
    console.error("❌ [MAILER] SMTP send failed:", err.message);
    logNonProdOtp(email, otp, "SMTP send failed");
    if ((process.env.NODE_ENV || "development") === "production") {
      throw err;
    }
    return { delivered: false, reason: err.message };
  }
}

async function verifyMailTransporter() {
  const nodeEnv = process.env.NODE_ENV || "development";
  const can = canUseRealEmail();

  if (!can.ok) {
    console.warn(`[MAILER] Transporter not active [${can.reason}] (NODE_ENV=${nodeEnv})`);
    return { ok: false, reason: can.reason };
  }

  const { transportOpts, meta } = getSmtpConfig();
  const transporter = getPooledTransporter(transportOpts);

  try {
    await transporter.verify();
    console.log("✅ Mail transporter verified");
    return { ok: true };
  } catch (err) {
    console.error("❌ Mail transporter verification failed:", err.message);
    if (/self[- ]signed certificate|certificate chain/i.test(err.message)) {
      console.warn(
        meta.allowSelfSigned
          ? "[MAILER] Self-signed TLS allowed; prefer SMTP_CA_FILE or SMTP_CA_BASE64."
          : "[MAILER] Consider setting SMTP_CA_FILE/SMTP_CA_BASE64 or SMTP_ALLOW_SELF_SIGNED=1 in dev."
      );
    }
    return { ok: false, reason: err.message };
  }
}

module.exports = { sendOtp, verifyMailTransporter, getSmtpConfig, canUseRealEmail };
