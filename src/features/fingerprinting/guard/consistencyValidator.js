function getChromeMajor(userAgent) {
  const match = String(userAgent || '').match(/Chrome\/(\d+)/);
  return match ? Number(match[1]) : null;
}

function validateFingerprintProfile(profile) {
  const issues = [];

  if (!profile || typeof profile !== 'object') {
    return ['Profile must be an object.'];
  }

  const uaMajor = getChromeMajor(profile.userAgent);
  const brandMajor = profile.clientHints?.fullVersionList?.[0]?.version
    ? Number(String(profile.clientHints.fullVersionList[0].version).split('.')[0])
    : null;

  if (profile.platform !== 'Win32') {
    issues.push('Navigator platform must match the Windows user-agent profile.');
  }

  if (!String(profile.userAgent || '').includes('Windows NT 10.0')) {
    issues.push('User-Agent must describe the same OS as navigator.platform.');
  }

  if (uaMajor && brandMajor && uaMajor !== brandMajor) {
    issues.push('User-Agent major version must match Client Hints major version.');
  }

  if (
    profile.acceptLanguage &&
    Array.isArray(profile.languages) &&
    !profile.acceptLanguage.startsWith(profile.languages[0])
  ) {
    issues.push('Accept-Language must agree with navigator.languages[0].');
  }

  if (![0.25, 0.5, 1, 2, 4, 8].includes(profile.deviceMemory)) {
    issues.push('deviceMemory must use Chromium rounded values.');
  }

  if (profile.screen) {
    if (profile.screen.availWidth > profile.screen.width) {
      issues.push('screen.availWidth cannot exceed screen.width.');
    }

    if (profile.screen.availHeight > profile.screen.height) {
      issues.push('screen.availHeight cannot exceed screen.height.');
    }

    if (profile.screen.colorDepth !== profile.screen.pixelDepth) {
      issues.push('screen colorDepth and pixelDepth should be consistent.');
    }
  }

  if (
    profile.timezone &&
    Number(profile.timezone.offsetMinutes) !== 0 &&
    profile.timezone.name === 'UTC'
  ) {
    issues.push('UTC timezone profile must use a zero offset.');
  }

  return issues;
}

module.exports = {
  validateFingerprintProfile
};
