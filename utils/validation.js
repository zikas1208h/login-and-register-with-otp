const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const USERNAME_REGEX = /^[a-zA-Z0-9._-]+$/;

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function normalizeEmail(value) {
  if (typeof value !== "string") return null;
  const normalized = value.trim().toLowerCase();
  return normalized.length > 0 ? normalized : null;
}

function isValidEmail(email) {
  if (typeof email !== "string") return false;
  const trimmed = email.trim();
  return trimmed.length > 0 && trimmed.length <= 254 && EMAIL_REGEX.test(trimmed);
}

function normalizeUsername(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (trimmed.length < 3 || trimmed.length > 30) return null;
  if (!USERNAME_REGEX.test(trimmed)) return null;
  return trimmed;
}

function validatePassword(value) {
  if (typeof value !== "string") {
    return { ok: false, error: "Password must be a string" };
  }
  if (value.length < 8 || value.length > 128) {
    return { ok: false, error: "Password must be between 8 and 128 characters" };
  }
  if (!/[a-zA-Z]/.test(value) || !/\d/.test(value)) {
    return {
      ok: false,
      error: "Password must contain at least one letter and one number"
    };
  }
  return { ok: true };
}

function isValidOtp(value, length = 6) {
  if (typeof value !== "string") return false;
  return new RegExp(`^\\d{${length}}$`).test(value);
}

module.exports = {
  isNonEmptyString,
  normalizeEmail,
  isValidEmail,
  normalizeUsername,
  validatePassword,
  isValidOtp
};
