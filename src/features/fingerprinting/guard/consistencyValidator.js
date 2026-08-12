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

  if (profile.webgl) {
    const webglIssues = validateWebGlProfile(profile.webgl);
    issues.push(...webglIssues);
  }

  if (profile.fonts) {
    const fontIssues = validateFontProfile(profile.fonts);
    issues.push(...fontIssues);
  }

  if (profile.webgpu?.mode !== 'limited') {
    issues.push('WebGPU profile must remain limited unless adapter entropy is normalized.');
  }

  if (profile.permissions) {
    const permissionIssues = validatePermissions(profile.permissions);
    issues.push(...permissionIssues);
  }

  if (profile.hardwareConcurrency < 2 || profile.hardwareConcurrency > 8) {
    issues.push('hardwareConcurrency must stay in a common desktop bucket.');
  }

  return issues;
}

function validateWebGlProfile(webgl) {
  const issues = [];
  const extensionSet = new Set(webgl.extensions || []);
  const webgl2ExtensionSet = new Set(webgl.webgl2Extensions || []);
  const numericLimits = webgl.numericLimits || {};
  const shaderPrecision = webgl.shaderPrecision || {};

  if (!String(webgl.vendor || '').includes('Intel')) {
    issues.push('WebGL vendor must match the Intel SecureSphere profile.');
  }

  if (!String(webgl.renderer || '').includes('ANGLE (Intel')) {
    issues.push('WebGL renderer must match the Windows ANGLE Intel profile.');
  }

  if (extensionSet.size !== (webgl.extensions || []).length) {
    issues.push('WebGL extension policy must not contain duplicates.');
  }

  if (webgl2ExtensionSet.size !== (webgl.webgl2Extensions || []).length) {
    issues.push('WebGL2 extension policy must not contain duplicates.');
  }

  for (const rareExtension of [
    'EXT_clip_control',
    'WEBGL_debug_shaders',
    'WEBGL_multi_draw',
    'WEBGL_polygon_mode',
    'WEBGL_provoking_vertex',
    'WEBGL_stencil_texturing',
    'EXT_disjoint_timer_query_webgl2'
  ]) {
    if (extensionSet.has(rareExtension) || webgl2ExtensionSet.has(rareExtension)) {
      issues.push(`High-entropy WebGL extension should not be exposed: ${rareExtension}.`);
    }
  }

  if (!extensionSet.has('WEBGL_debug_renderer_info')) {
    issues.push('WEBGL_debug_renderer_info must remain available for normalized values.');
  }

  if (
    numericLimits.MAX_COLOR_ATTACHMENTS &&
    numericLimits.MAX_DRAW_BUFFERS &&
    numericLimits.MAX_COLOR_ATTACHMENTS !== numericLimits.MAX_DRAW_BUFFERS
  ) {
    issues.push('MAX_COLOR_ATTACHMENTS and MAX_DRAW_BUFFERS should stay coherent.');
  }

  if (
    numericLimits.MAX_TEXTURE_SIZE &&
    numericLimits.MAX_RENDERBUFFER_SIZE &&
    numericLimits.MAX_RENDERBUFFER_SIZE > numericLimits.MAX_TEXTURE_SIZE
  ) {
    issues.push('MAX_RENDERBUFFER_SIZE must not exceed MAX_TEXTURE_SIZE.');
  }

  for (const [name, precision] of Object.entries(shaderPrecision)) {
    if (precision.rangeMax < precision.rangeMin) {
      issues.push(`${name} shader precision has an impossible range.`);
    }

    if (precision.precision < 0) {
      issues.push(`${name} shader precision cannot be negative.`);
    }
  }

  return issues;
}

function validateFontProfile(fonts) {
  const issues = [];
  const common = new Set(fonts.commonFamilies || []);
  const generics = new Set(fonts.genericFamilies || []);

  if (fonts.localFontsEnabled !== false) {
    issues.push('Font profile must disable local-font lookup policy where CDP supports it.');
  }

  for (const requiredFamily of [
    'Arial',
    'Times New Roman',
    'Courier New',
    'Segoe UI'
  ]) {
    if (!common.has(requiredFamily)) {
      issues.push(`Font profile missing common Windows family: ${requiredFamily}.`);
    }
  }

  for (const requiredGeneric of [
    'serif',
    'sans-serif',
    'monospace',
    'system-ui'
  ]) {
    if (!generics.has(requiredGeneric)) {
      issues.push(`Font profile missing generic family: ${requiredGeneric}.`);
    }
  }

  for (const rareFamily of fonts.blockedProbeFamilies || []) {
    if (common.has(rareFamily)) {
      issues.push(`Rare/custom font must not be exposed as common: ${rareFamily}.`);
    }
  }

  return issues;
}

function validatePermissions(permissions) {
  const issues = [];

  if (permissions.geolocation !== 'denied') {
    issues.push('Geolocation permission must be denied by default.');
  }

  for (const permission of ['notifications', 'midi']) {
    if (permissions[permission] !== 'denied') {
      issues.push(`${permission} permission must be denied by default.`);
    }
  }

  for (const permission of ['camera', 'microphone']) {
    if (!['prompt', 'denied'].includes(permissions[permission])) {
      issues.push(`${permission} permission must be prompt or denied.`);
    }
  }

  return issues;
}

module.exports = {
  validateFingerprintProfile,
  validateWebGlProfile,
  validateFontProfile,
  validatePermissions
};
