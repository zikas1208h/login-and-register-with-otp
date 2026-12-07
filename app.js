const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const { getConfig } = require("./config/env");
const { securityHeaders, sanitizeNoSql } = require("./middleware/security");
const { createRateLimiter } = require("./middleware/rateLimit");
const { notFoundHandler, errorHandler } = require("./middleware/errorHandler");
const { createAuthRouter } = require("./routes/auth");

function createApp(options = {}) {
  const cfg = getConfig();
  const app = express();

  app.disable("x-powered-by");
  if (options.trustProxy) {
    app.set("trust proxy", options.trustProxy);
  }

  app.use(securityHeaders);

  const allowedOrigins = (options.frontendUrl || cfg.frontendUrl || "")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);

  if (allowedOrigins.length > 0) {
    app.use(
      cors({
        origin: (origin, cb) => {
          if (!origin || allowedOrigins.includes(origin)) {
            return cb(null, true);
          }
          return cb(Object.assign(new Error("Origin not allowed by CORS"), { statusCode: 403 }));
        },
        credentials: true
      })
    );
  }

  app.use(express.json({ limit: "16kb" }));
  app.use(sanitizeNoSql);

  const apiLimiter =
    options.apiLimiter ||
    createRateLimiter({
      windowMs: 15 * 60 * 1000,
      max: 200,
      message: "Too many API requests, please try again later."
    });

  app.use("/api", apiLimiter);

  const checkDb =
    options.checkDb || (() => mongoose.connection.readyState === 1);

  app.get("/", (_req, res) => {
    res.status(200).json({
      service: "otp-auth-mongo",
      version: "2.0.0",
      status: "running"
    });
  });

  app.get("/health", (_req, res) => {
    const dbConnected = !!checkDb();
    res.status(dbConnected ? 200 : 503).json({
      status: dbConnected ? "OK" : "DEGRADED",
      mongodb: dbConnected ? "connected" : "disconnected",
      timestamp: new Date().toISOString()
    });
  });

  app.use("/api/auth", options.authRouter || createAuthRouter(options.authDeps));

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}

module.exports = { createApp };
