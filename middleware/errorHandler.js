const { getConfig } = require("../config/env");

function notFoundHandler(_req, res) {
  res.status(404).json({ error: "Route not found" });
}

function errorHandler(err, _req, res, _next) {
  if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
    return res.status(400).json({ error: "Invalid JSON payload" });
  }

  if (err?.code === 11000) {
    const field = Object.keys(err.keyPattern || {})[0] || "field";
    return res.status(409).json({ error: `${field} already in use` });
  }

  if (err?.name === "ValidationError") {
    return res.status(400).json({ error: "Validation failed", details: err.message });
  }

  const status = Number(err?.statusCode || err?.status) || 500;
  const { nodeEnv } = getConfig();
  if (status >= 500) {
    console.error("[ERROR]", err);
    return res.status(500).json({
      error: nodeEnv === "production" ? "Internal server error" : err?.message || "Internal server error"
    });
  }

  return res.status(status).json({ error: err?.message || "Request failed" });
}

module.exports = { notFoundHandler, errorHandler };
