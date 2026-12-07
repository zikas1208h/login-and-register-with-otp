const { verifyAccessToken } = require("../utils/token");

function extractBearerToken(req) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader !== "string" || !authHeader.startsWith("Bearer ")) {
    return null;
  }
  const token = authHeader.slice(7).trim();
  return token.length > 0 ? token : null;
}

function protect(req, res, next) {
  const token = extractBearerToken(req);
  if (!token) {
    return res.status(401).json({ error: "Authorization Bearer token is required" });
  }

  try {
    const decoded = verifyAccessToken(token);
    req.user = {
      id: decoded.sub,
      username: decoded.username,
      email: decoded.email,
      role: decoded.role,
      emailVerified: !!decoded.emailVerified
    };
    return next();
  } catch {
    return res.status(401).json({ error: "Token is invalid or expired" });
  }
}

module.exports = protect;
module.exports.protect = protect;
module.exports.extractBearerToken = extractBearerToken;
