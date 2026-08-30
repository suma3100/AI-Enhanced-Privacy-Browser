(function attachLocalTimeFormatter(global) {
  const SQLITE_UTC_PATTERN = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?$/;
  const ISO_WITHOUT_ZONE_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/;
  let configuredTimeZone = '';
  let configuredOffsetMinutes = null;

  function setLocalTimeZone(timeZone, offsetMinutes = null) {
    const value = String(timeZone || '').trim();
    const offset = Number(offsetMinutes);

    if (Number.isFinite(offset)) {
      configuredOffsetMinutes = offset;
    }

    if (value) {
      try {
        new Intl.DateTimeFormat(undefined, { timeZone: value }).format(new Date());
        configuredTimeZone = value;
      } catch {
        configuredTimeZone = '';
      }
    }
  }

  function parseStoredTimestamp(value) {
    if (value instanceof Date) {
      return new Date(value.getTime());
    }

    if (typeof value === 'number' && Number.isFinite(value)) {
      return new Date(value);
    }

    const text = String(value || '').trim();
    if (!text) {
      return null;
    }

    if (SQLITE_UTC_PATTERN.test(text)) {
      return new Date(`${text.replace(' ', 'T')}Z`);
    }

    if (ISO_WITHOUT_ZONE_PATTERN.test(text)) {
      return new Date(`${text}Z`);
    }

    const parsed = new Date(text);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }

  function formatLocalDateTime(value, fallback = 'Unknown') {
    const date = parseStoredTimestamp(value);
    if (!date || Number.isNaN(date.getTime())) {
      return fallback;
    }

    if (Number.isFinite(configuredOffsetMinutes)) {
      const shiftedDate = new Date(date.getTime() + configuredOffsetMinutes * 60 * 1000);
      return new Intl.DateTimeFormat(undefined, {
        timeZone: 'UTC',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: 'numeric',
        minute: '2-digit'
      }).format(shiftedDate);
    }

    return new Intl.DateTimeFormat(undefined, {
      ...(configuredTimeZone ? { timeZone: configuredTimeZone } : {}),
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: 'numeric',
      minute: '2-digit'
    }).format(date);
  }

  const api = {
    setLocalTimeZone,
    parseStoredTimestamp,
    formatLocalDateTime
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }

  global.SecureSphereTime = api;
})(typeof window !== 'undefined' ? window : globalThis);
