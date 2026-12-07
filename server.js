require("dotenv").config();
const mongoose = require("mongoose");
const { validateBootEnv } = require("./config/env");
const { verifyMailTransporter } = require("./utils/mailer");
const { createApp } = require("./app");

async function start() {
  let cfg;
  try {
    cfg = validateBootEnv();
  } catch (err) {
    console.error(`❌ Boot configuration error: ${err.message}`);
    process.exit(1);
  }

  const app = createApp();

  verifyMailTransporter().catch(() => {
    /* logged inside verifyMailTransporter */
  });

  await mongoose.connect(cfg.mongoUri);
  console.log("✅ MongoDB connected");

  const server = app.listen(cfg.port, () => {
    console.log(`🚀 Server running on port ${cfg.port}`);
  });

  async function shutdown(signal) {
    console.log(`\n${signal} received — shutting down gracefully...`);
    server.close(async () => {
      try {
        await mongoose.connection.close();
      } finally {
        process.exit(0);
      }
    });
  }

  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

start().catch((err) => {
  console.error("❌ Failed to start server:", err.message);
  process.exit(1);
});
