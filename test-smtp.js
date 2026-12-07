require("dotenv").config();
const nodemailer = require("nodemailer");
const { getSmtpConfig, verifyMailTransporter, canUseRealEmail } = require("./utils/mailer");

(async () => {
  const can = canUseRealEmail();
  const { transportOpts, meta } = getSmtpConfig();

  console.log("SMTP configuration:", {
    host: transportOpts.host,
    port: transportOpts.port,
    secure: transportOpts.secure,
    user: transportOpts.auth?.user,
    from: meta.from
  });

  if (!can.ok) {
    console.error(`❌ Cannot run SMTP test: ${can.reason}`);
    process.exit(1);
  }

  const verified = await verifyMailTransporter();
  if (!verified.ok) {
    process.exit(1);
  }

  const transporter = nodemailer.createTransport(transportOpts);
  try {
    const info = await transporter.sendMail({
      from: meta.from,
      to: transportOpts.auth.user,
      subject: "SMTP Test",
      text: "If you see this, SMTP credentials work."
    });
    console.log("✅ Test email sent. MessageID:", info.messageId);
  } catch (err) {
    console.error("❌ SMTP send failed:", err.message);
    process.exit(1);
  } finally {
    if (typeof transporter.close === "function") {
      transporter.close();
    }
  }
})();
