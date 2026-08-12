const SECURESPHERE_FONT_PROFILE = Object.freeze({
  mode: 'limited-local-fonts',
  localFontsEnabled: false,
  commonFamilies: Object.freeze([
    'Arial',
    'Times New Roman',
    'Courier New',
    'Segoe UI'
  ]),
  genericFamilies: Object.freeze([
    'serif',
    'sans-serif',
    'monospace',
    'cursive',
    'fantasy',
    'system-ui'
  ]),
  blockedProbeFamilies: Object.freeze([
    'Agency FB',
    'Algerian',
    'Bebas Neue',
    'Blackadder ITC',
    'Broadway',
    'Chiller',
    'Gigi',
    'Jokerman',
    'Magneto',
    'Matura MT Script Capitals',
    'Viner Hand ITC',
    'Vivaldi',
    'Vladimir Script'
  ])
});

function cloneFontProfile(profile = SECURESPHERE_FONT_PROFILE) {
  return {
    ...profile,
    commonFamilies: [...profile.commonFamilies],
    genericFamilies: [...profile.genericFamilies],
    blockedProbeFamilies: [...profile.blockedProbeFamilies]
  };
}

function createMockNativeFontEnvironment(families) {
  return {
    families: [...families].sort((a, b) => a.localeCompare(b))
  };
}

function normalizeMockFontEnvironment(nativeEnvironment, profile = SECURESPHERE_FONT_PROFILE) {
  const nativeFamilies = new Set(
    (nativeEnvironment?.families || []).map((family) => family.toLowerCase())
  );
  const observableFamilies = [
    ...profile.genericFamilies,
    ...profile.commonFamilies.filter((family) =>
      nativeFamilies.has(family.toLowerCase())
    )
  ];

  return {
    mode: profile.mode,
    localFontsEnabled: profile.localFontsEnabled,
    families: observableFamilies
  };
}

module.exports = {
  SECURESPHERE_FONT_PROFILE,
  cloneFontProfile,
  createMockNativeFontEnvironment,
  normalizeMockFontEnvironment
};
