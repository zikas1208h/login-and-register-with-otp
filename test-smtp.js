require("dotenv").config();
const nodemailer = require("nodemailer");

(async () => {
  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS } = process.env;
  console.log("Using SMTP vars:", {
    SMTP_HOST, SMTP_PORT, SMTP_USER,
    PASS_LEN: SMTP_PASS ? SMTP_PASS.length : 0
  });

  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
    console.log("Missing SMTP vars. Abort test.");
    return;
  }

  const transporter = nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT) || 465,
    secure: (Number(SMTP_PORT) || 465) === 465,
    auth: { user: SMTP_USER, pass: SMTP_PASS }
  });

  try {
    await transporter.verify();
    console.log("✅ SMTP verify success — sending test mail...");
    const info = await transporter.sendMail({
      from: SMTP_USER,
      to: SMTP_USER,
      subject: "SMTP Test",
      text: "If you see this, SMTP credentials work."
    });
    console.log("MessageID:", info.messageId);
  } catch (e) {
    console.error("❌ SMTP test failed:", e.message);
  }
})();