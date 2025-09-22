// utils/mailer.js
// Sends OTP via email when SMTP is configured; otherwise logs OTP to console.
// Adds robust TLS options and a boot-time verify that respects env flags.

let nodemailerLoaded = false;
let nodemailer;
try {
  nodemailer = require("nodemailer");
  nodemailerLoaded = true;
} catch {
  nodemailerLoaded = false;
}

const fs = require("fs");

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

  // Determine secure flag: default secure=true for port 465 else false.
  const port = Number(SMTP_PORT || 587);
  const secureDefault = String(port) === "465";
  const secure = parseBool(SMTP_SECURE, secureDefault);

  // TLS options
  const tls = {};

  // Allow self-signed (DEV ONLY). Prefer using SMTP_CA_FILE/SMTP_CA_BASE64 instead.
  const allowSelfSigned =
    parseBool(SMTP_ALLOW_SELF_SIGNED, false) ||
    String(SMTP_TLS_REJECT_UNAUTHORIZED) === "0";

  if (allowSelfSigned) {
    tls.rejectUnauthorized = false;
  }

  // Provide a CA if you have one (recommended over allowing self-signed)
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
    host: SMTP_HOST,
    port,
    secure,
    auth: { user: SMTP_USER, pass: SMTP_PASS },
    // If your SMTP doesn’t support STARTTLS and you’re on port 587, you may need ignoreTLS=true (DEV only)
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

function canUseRealEmail() {
  const { DISABLE_EMAIL } = process.env;
  const { missing } = getSmtpConfig();

  if (DISABLE_EMAIL === "1") return { ok: false, reason: "DISABLE_EMAIL=1" };
  if (!nodemailerLoaded) return { ok: false, reason: "nodemailer not installed" };
  if (missing.length) return { ok: false, reason: `missing SMTP vars: ${missing.join(", ")}` };

  return { ok: true };
}

async function sendOtp(email, otp) {
  const { NODE_ENV } = process.env;
  const can = canUseRealEmail();

  if (!can.ok) {
    console.log(`[MAILER] OTP for ${email}: ${otp} [log-only: ${can.reason}, NODE_ENV=${NODE_ENV || "undefined"}]`);
    return;
  }

  const { transportOpts, meta } = getSmtpConfig();
  const transporter = nodemailer.createTransport(transportOpts);

  try {
    await transporter.sendMail({
      from: meta.from,
      to: email,
      subject: "Your OTP Code",
      text: `Your OTP is: ${otp}`,
      html: `<p>Your OTP is: <b>${otp}</b></p>`
    });
    const tlsInfo = meta.hasCA
      ? "with custom CA"
      : meta.allowSelfSigned
      ? "allowing self-signed"
      : meta.secure
      ? "secure TLS"
      : transportOpts.ignoreTLS
      ? "no TLS (ignoreTLS)"
      : "STARTTLS";
    console.log(`✅ [MAILER] Sent OTP email to ${email} via ${transportOpts.host}:${transportOpts.port} (${tlsInfo})`);
  } catch (err) {
    console.error("❌ [MAILER] SMTP send failed:", err.message);
    // Fall back to console so you still see the OTP during setup
    console.log(`[MAILER] OTP for ${email}: ${otp} [log-only: SMTP send failed]`);
  }
}

// Call this once during boot
async function verifyMailTransporter() {
  const { NODE_ENV, DISABLE_EMAIL } = process.env;
  const can = canUseRealEmail();

  if (!can.ok) {
    console.warn(`[MAILER] Transporter not active [${can.reason}] (NODE_ENV=${NODE_ENV || "undefined"}, DISABLE_EMAIL=${DISABLE_EMAIL || "undefined"})`);
    return { ok: false, reason: can.reason };
  }

  const { transportOpts, meta } = getSmtpConfig();
  const transporter = nodemailer.createTransport(transportOpts);

  try {
    await transporter.verify();
    console.log("✅ Mail transporter verified");
    return { ok: true };
  } catch (err) {
    console.error("❌ Mail transporter verification failed:", err.message);

    // Helpful hint if it looks like a self-signed/inspection proxy issue
    if (/self[- ]signed certificate|certificate chain/i.test(err.message)) {
      console.warn(
        meta.allowSelfSigned
          ? "[MAILER] You enabled self-signed already; consider providing SMTP_CA_FILE or SMTP_CA_BASE64 instead for proper trust."
          : "[MAILER] If this is a dev SMTP or a corporate MITM proxy, set SMTP_ALLOW_SELF_SIGNED=1 (DEV ONLY) or provide a trusted CA via SMTP_CA_FILE/SMTP_CA_BASE64."
      );
    }
    return { ok: false, reason: err.message };
  }
}

module.exports = { sendOtp, verifyMailTransporter };