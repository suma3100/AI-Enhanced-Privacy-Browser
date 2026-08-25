const { getEventDetailSchema } = require('./eventSchemas');

const SENSITIVE_QUERY_KEY_PATTERN = /(?:pass(?:word)?|pwd|token|secret|session|auth|authorization|api[-_]?key|access[-_]?key|email|e[-_]?mail|phone|mobile|otp|code|credential|cookie)/i;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA256_HEX_PATTERN = /^(?:0x)?[0-9a-f]{64}$/i;
const MAX_URL_LENGTH = 4096;

function sanitizeUrl(rawValue) {
  const value = String(rawValue || '').trim();
  if (!value || value.length > MAX_URL_LENGTH) {
    throw new Error('Audit URL is empty or exceeds the allowed length');
  }

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error('Audit URL is not a valid URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Audit URL must use http or https');
  }

  // Never persist URL credentials or fragments in the audit database.
  parsed.username = '';
  parsed.password = '';
  parsed.hash = '';

  // Preserve security-relevant query structure while removing values that are
  // commonly credentials, identifiers, or personal information.
  for (const [key] of parsed.searchParams.entries()) {
    if (SENSITIVE_QUERY_KEY_PATTERN.test(key)) {
      parsed.searchParams.set(key, 'REDACTED');
    }
  }

  return parsed.toString();
}

function normalizeString(value, rule, fieldName) {
  if (typeof value !== 'string') {
    throw new Error(`Audit field ${fieldName} must be a string`);
  }

  const normalized = value.trim();
  if (!normalized) {
    throw new Error(`Audit field ${fieldName} must not be empty`);
  }
  if (rule.maxLength && normalized.length > rule.maxLength) {
    throw new Error(`Audit field ${fieldName} exceeds ${rule.maxLength} characters`);
  }
  return normalized;
}

function normalizePrimitive(value, fieldName) {
  if (
    value === null ||
    typeof value === 'string' ||
    typeof value === 'boolean' ||
    (typeof value === 'number' && Number.isFinite(value))
  ) {
    if (typeof value === 'string' && value.length > 256) {
      throw new Error(`Audit field ${fieldName} exceeds 256 characters`);
    }
    return value;
  }

  throw new Error(`Audit field ${fieldName} must be a JSON primitive`);
}

function normalizeValue(value, rule, fieldName) {
  if (value === null) {
    if (rule.nullable) {
      return null;
    }
    throw new Error(`Audit field ${fieldName} cannot be null`);
  }

  switch (rule.type) {
    case 'string':
      return normalizeString(value, rule, fieldName);

    case 'integer': {
      if (!Number.isInteger(value)) {
        throw new Error(`Audit field ${fieldName} must be an integer`);
      }
      if (Number.isFinite(rule.min) && value < rule.min) {
        throw new Error(`Audit field ${fieldName} is below the minimum value`);
      }
      if (Number.isFinite(rule.max) && value > rule.max) {
        throw new Error(`Audit field ${fieldName} exceeds the maximum value`);
      }
      return value;
    }

    case 'enum': {
      if (!rule.values.includes(value)) {
        throw new Error(`Audit field ${fieldName} has an unsupported value`);
      }
      return value;
    }

    case 'uuid': {
      const normalized = normalizeString(value, { maxLength: 64 }, fieldName);
      if (!UUID_PATTERN.test(normalized)) {
        throw new Error(`Audit field ${fieldName} must be a UUID`);
      }
      return normalized.toLowerCase();
    }

    case 'sha256Hex': {
      const normalized = normalizeString(value, { maxLength: 66 }, fieldName);
      if (!SHA256_HEX_PATTERN.test(normalized)) {
        throw new Error(`Audit field ${fieldName} must be a SHA-256 hex digest`);
      }
      return normalized.replace(/^0x/i, '').toLowerCase();
    }

    case 'url':
      return sanitizeUrl(value);

    case 'stringArray': {
      if (!Array.isArray(value)) {
        throw new Error(`Audit field ${fieldName} must be an array`);
      }
      if (rule.maxItems && value.length > rule.maxItems) {
        throw new Error(`Audit field ${fieldName} has too many entries`);
      }
      return value.map((item, index) => normalizeString(
        item,
        { maxLength: rule.maxItemLength || 160 },
        `${fieldName}[${index}]`
      ));
    }

    case 'primitive':
      return normalizePrimitive(value, fieldName);

    default:
      throw new Error(`Unsupported audit schema rule for ${fieldName}`);
  }
}

function sanitizeSecurityEventDetails(eventType, rawDetails) {
  if (!rawDetails || typeof rawDetails !== 'object' || Array.isArray(rawDetails)) {
    throw new Error('Security audit event details must be an object');
  }

  const schema = getEventDetailSchema(eventType);
  const sanitized = {};

  // Strict allowlist: only fields declared in the event schema can survive.
  // Unknown fields (including passwords, IPs, cookies, tokens, form data, etc.)
  // are never copied into the persisted audit record.
  for (const [fieldName, rule] of Object.entries(schema)) {
    const hasValue = Object.prototype.hasOwnProperty.call(rawDetails, fieldName);

    if (!hasValue) {
      if (rule.required) {
        throw new Error(`Required audit field is missing: ${fieldName}`);
      }
      continue;
    }

    sanitized[fieldName] = normalizeValue(rawDetails[fieldName], rule, fieldName);
  }

  return sanitized;
}

module.exports = {
  sanitizeSecurityEventDetails,
  sanitizeUrl
};
