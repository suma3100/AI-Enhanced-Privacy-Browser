const WEBGL_CONSTANTS = Object.freeze({
  VENDOR: 0x1f00,
  RENDERER: 0x1f01,
  VERSION: 0x1f02,
  SHADING_LANGUAGE_VERSION: 0x8b8c,
  ALIASED_LINE_WIDTH_RANGE: 0x846e,
  ALIASED_POINT_SIZE_RANGE: 0x846d,
  MAX_TEXTURE_SIZE: 0x0d33,
  MAX_VIEWPORT_DIMS: 0x0d3a,
  MAX_CUBE_MAP_TEXTURE_SIZE: 0x851c,
  MAX_RENDERBUFFER_SIZE: 0x84e8,
  MAX_VERTEX_ATTRIBS: 0x8869,
  MAX_VERTEX_UNIFORM_VECTORS: 0x8dfb,
  MAX_VARYING_VECTORS: 0x8dfc,
  MAX_COMBINED_TEXTURE_IMAGE_UNITS: 0x8b4d,
  MAX_VERTEX_TEXTURE_IMAGE_UNITS: 0x8b4c,
  MAX_TEXTURE_IMAGE_UNITS: 0x8872,
  MAX_FRAGMENT_UNIFORM_VECTORS: 0x8dfd,
  MAX_SAMPLES: 0x8d57,
  MAX_DRAW_BUFFERS: 0x8824,
  MAX_COLOR_ATTACHMENTS: 0x8cdf,
  MAX_3D_TEXTURE_SIZE: 0x8073,
  MAX_ARRAY_TEXTURE_LAYERS: 0x88ff,
  MAX_TEXTURE_LOD_BIAS: 0x84fd,
  MAX_ELEMENTS_INDICES: 0x80e9,
  MAX_ELEMENTS_VERTICES: 0x80e8,
  MAX_TRANSFORM_FEEDBACK_SEPARATE_ATTRIBS: 0x8c8b,
  MAX_TRANSFORM_FEEDBACK_SEPARATE_COMPONENTS: 0x8c80,
  MAX_TRANSFORM_FEEDBACK_INTERLEAVED_COMPONENTS: 0x8c8a,
  MAX_UNIFORM_BUFFER_BINDINGS: 0x8a2f,
  MAX_UNIFORM_BLOCK_SIZE: 0x8a30,
  MAX_VERTEX_UNIFORM_BLOCKS: 0x8a2b,
  MAX_FRAGMENT_UNIFORM_BLOCKS: 0x8a2d,
  MAX_COMBINED_UNIFORM_BLOCKS: 0x8a2e,
  MAX_VERTEX_OUTPUT_COMPONENTS: 0x9122,
  MAX_FRAGMENT_INPUT_COMPONENTS: 0x9125,
  MAX_SERVER_WAIT_TIMEOUT: 0x9111,
  UNMASKED_VENDOR_WEBGL: 0x9245,
  UNMASKED_RENDERER_WEBGL: 0x9246,
  MAX_TEXTURE_MAX_ANISOTROPY_EXT: 0x84ff
});

const SHADER_PRECISION_CONSTANTS = Object.freeze({
  VERTEX_SHADER: 0x8b31,
  FRAGMENT_SHADER: 0x8b30,
  LOW_FLOAT: 0x8df0,
  MEDIUM_FLOAT: 0x8df1,
  HIGH_FLOAT: 0x8df2,
  LOW_INT: 0x8df3,
  MEDIUM_INT: 0x8df4,
  HIGH_INT: 0x8df5
});

const DEFAULT_WEBGL_PROFILE = Object.freeze({
  vendor: 'Google Inc. (Intel)',
  renderer: 'ANGLE (Intel, Intel(R) UHD Graphics, D3D11)',
  reportedVendor: 'WebKit',
  reportedRenderer: 'WebKit WebGL',
  version: 'WebGL 1.0 (OpenGL ES 2.0 Chromium)',
  version2: 'WebGL 2.0 (OpenGL ES 3.0 Chromium)',
  shadingLanguageVersion:
    'WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)',
  shadingLanguageVersion2:
    'WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)',
  contextAttributes: Object.freeze({
    alpha: true,
    antialias: true,
    depth: true,
    desynchronized: false,
    failIfMajorPerformanceCaveat: false,
    powerPreference: 'default',
    premultipliedAlpha: true,
    preserveDrawingBuffer: false,
    stencil: false,
    xrCompatible: false
  }),
  extensions: Object.freeze([
    'ANGLE_instanced_arrays',
    'EXT_blend_minmax',
    'EXT_color_buffer_half_float',
    'EXT_float_blend',
    'EXT_frag_depth',
    'EXT_sRGB',
    'EXT_shader_texture_lod',
    'EXT_texture_filter_anisotropic',
    'OES_element_index_uint',
    'OES_fbo_render_mipmap',
    'OES_standard_derivatives',
    'OES_texture_float',
    'OES_texture_float_linear',
    'OES_texture_half_float',
    'OES_texture_half_float_linear',
    'OES_vertex_array_object',
    'WEBGL_color_buffer_float',
    'WEBGL_compressed_texture_s3tc',
    'WEBGL_debug_renderer_info',
    'WEBGL_depth_texture',
    'WEBGL_lose_context'
  ]),
  webgl2Extensions: Object.freeze([
    'EXT_color_buffer_float',
    'EXT_color_buffer_half_float',
    'EXT_float_blend',
    'EXT_texture_filter_anisotropic',
    'OES_texture_float_linear',
    'WEBGL_compressed_texture_s3tc',
    'WEBGL_debug_renderer_info',
    'WEBGL_lose_context'
  ]),
  numericLimits: Object.freeze({
    MAX_TEXTURE_SIZE: 8192,
    MAX_CUBE_MAP_TEXTURE_SIZE: 8192,
    MAX_RENDERBUFFER_SIZE: 8192,
    MAX_VERTEX_ATTRIBS: 16,
    MAX_VERTEX_UNIFORM_VECTORS: 256,
    MAX_VARYING_VECTORS: 15,
    MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
    MAX_VERTEX_TEXTURE_IMAGE_UNITS: 16,
    MAX_TEXTURE_IMAGE_UNITS: 16,
    MAX_FRAGMENT_UNIFORM_VECTORS: 224,
    MAX_SAMPLES: 4,
    MAX_TEXTURE_MAX_ANISOTROPY_EXT: 8,
    MAX_DRAW_BUFFERS: 4,
    MAX_COLOR_ATTACHMENTS: 4,
    MAX_3D_TEXTURE_SIZE: 1024,
    MAX_ARRAY_TEXTURE_LAYERS: 256,
    MAX_TEXTURE_LOD_BIAS: 2,
    MAX_ELEMENTS_INDICES: 150000,
    MAX_ELEMENTS_VERTICES: 150000,
    MAX_TRANSFORM_FEEDBACK_SEPARATE_ATTRIBS: 4,
    MAX_TRANSFORM_FEEDBACK_SEPARATE_COMPONENTS: 4,
    MAX_TRANSFORM_FEEDBACK_INTERLEAVED_COMPONENTS: 64,
    MAX_UNIFORM_BUFFER_BINDINGS: 24,
    MAX_UNIFORM_BLOCK_SIZE: 16384,
    MAX_VERTEX_UNIFORM_BLOCKS: 12,
    MAX_FRAGMENT_UNIFORM_BLOCKS: 12,
    MAX_COMBINED_UNIFORM_BLOCKS: 24,
    MAX_VERTEX_OUTPUT_COMPONENTS: 64,
    MAX_FRAGMENT_INPUT_COMPONENTS: 64,
    MAX_SERVER_WAIT_TIMEOUT: 0
  }),
  rangeLimits: Object.freeze({
    ALIASED_LINE_WIDTH_RANGE: Object.freeze([1, 1]),
    ALIASED_POINT_SIZE_RANGE: Object.freeze([1, 1024]),
    MAX_VIEWPORT_DIMS: Object.freeze([8192, 8192])
  }),
  shaderPrecision: Object.freeze({
    LOW_FLOAT: Object.freeze({ rangeMin: 127, rangeMax: 127, precision: 23 }),
    MEDIUM_FLOAT: Object.freeze({ rangeMin: 127, rangeMax: 127, precision: 23 }),
    HIGH_FLOAT: Object.freeze({ rangeMin: 127, rangeMax: 127, precision: 23 }),
    LOW_INT: Object.freeze({ rangeMin: 31, rangeMax: 31, precision: 0 }),
    MEDIUM_INT: Object.freeze({ rangeMin: 31, rangeMax: 31, precision: 0 }),
    HIGH_INT: Object.freeze({ rangeMin: 31, rangeMax: 31, precision: 0 })
  })
});

const NUMERIC_PARAMETER_NAMES = Object.freeze(
  Object.keys(DEFAULT_WEBGL_PROFILE.numericLimits)
);
const RANGE_PARAMETER_NAMES = Object.freeze(
  Object.keys(DEFAULT_WEBGL_PROFILE.rangeLimits)
);

function cloneWebGlProfile(profile = DEFAULT_WEBGL_PROFILE) {
  return {
    ...profile,
    contextAttributes: { ...profile.contextAttributes },
    extensions: [...profile.extensions],
    webgl2Extensions: [...profile.webgl2Extensions],
    numericLimits: { ...profile.numericLimits },
    rangeLimits: Object.fromEntries(
      Object.entries(profile.rangeLimits).map(([name, value]) => [name, [...value]])
    ),
    shaderPrecision: Object.fromEntries(
      Object.entries(profile.shaderPrecision).map(([name, value]) => [
        name,
        { ...value }
      ])
    )
  };
}

function asNumber(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function capNumericValue(nativeValue, profileValue) {
  const nativeNumber = asNumber(nativeValue);

  if (nativeNumber === null) {
    return profileValue;
  }

  return Math.min(nativeNumber, profileValue);
}

function capRangeValue(nativeValue, profileValue) {
  if (!nativeValue || typeof nativeValue.length !== 'number') {
    return [...profileValue];
  }

  return [
    profileValue[0],
    Math.min(Number(nativeValue[1]) || profileValue[1], profileValue[1])
  ];
}

function normalizeExtensionList(nativeExtensions, profile, contextType = 'webgl') {
  const nativeSet = new Set(Array.isArray(nativeExtensions) ? nativeExtensions : []);
  const policy = contextType === 'webgl2'
    ? profile.webgl2Extensions
    : profile.extensions;

  return policy.filter((extension) => nativeSet.has(extension));
}

function normalizeShaderPrecision(nativeValue, profile, precisionType) {
  const precisionName = Object.entries(SHADER_PRECISION_CONSTANTS)
    .find(([, value]) => value === precisionType)?.[0];
  const target = precisionName ? profile.shaderPrecision[precisionName] : null;

  if (!target) {
    return nativeValue;
  }

  if (!nativeValue) {
    return { ...target };
  }

  return {
    rangeMin: Math.min(Number(nativeValue.rangeMin) || target.rangeMin, target.rangeMin),
    rangeMax: Math.min(Number(nativeValue.rangeMax) || target.rangeMax, target.rangeMax),
    precision: Math.min(Number(nativeValue.precision) || target.precision, target.precision)
  };
}

function parameterNameForConstant(parameter) {
  return Object.entries(WEBGL_CONSTANTS)
    .find(([, value]) => value === parameter)?.[0] || null;
}

function normalizeWebGlParameter(parameter, nativeValue, profile, contextType = 'webgl') {
  const name = parameterNameForConstant(parameter);

  if (parameter === WEBGL_CONSTANTS.VENDOR) {
    return profile.reportedVendor;
  }

  if (parameter === WEBGL_CONSTANTS.RENDERER) {
    return profile.reportedRenderer;
  }

  if (parameter === WEBGL_CONSTANTS.VERSION) {
    return contextType === 'webgl2' ? profile.version2 : profile.version;
  }

  if (parameter === WEBGL_CONSTANTS.SHADING_LANGUAGE_VERSION) {
    return contextType === 'webgl2'
      ? profile.shadingLanguageVersion2
      : profile.shadingLanguageVersion;
  }

  if (parameter === WEBGL_CONSTANTS.UNMASKED_VENDOR_WEBGL) {
    return profile.vendor;
  }

  if (parameter === WEBGL_CONSTANTS.UNMASKED_RENDERER_WEBGL) {
    return profile.renderer;
  }

  if (name && NUMERIC_PARAMETER_NAMES.includes(name)) {
    return capNumericValue(nativeValue, profile.numericLimits[name]);
  }

  if (name && RANGE_PARAMETER_NAMES.includes(name)) {
    return capRangeValue(nativeValue, profile.rangeLimits[name]);
  }

  return nativeValue;
}

function createMockNativeProfile(values) {
  return {
    extensions: values.extensions || [],
    webgl2Extensions: values.webgl2Extensions || values.extensions || [],
    parameters: values.parameters || {},
    shaderPrecision: values.shaderPrecision || {}
  };
}

function normalizeMockWebGlProfile(nativeProfile, profile = DEFAULT_WEBGL_PROFILE) {
  const protectedProfile = {
    extensions: normalizeExtensionList(nativeProfile.extensions, profile, 'webgl'),
    webgl2Extensions: normalizeExtensionList(
      nativeProfile.webgl2Extensions,
      profile,
      'webgl2'
    ),
    parameters: {},
    shaderPrecision: {}
  };

  for (const name of [
    'VENDOR',
    'RENDERER',
    'VERSION',
    'SHADING_LANGUAGE_VERSION',
    'UNMASKED_VENDOR_WEBGL',
    'UNMASKED_RENDERER_WEBGL',
    ...NUMERIC_PARAMETER_NAMES,
    ...RANGE_PARAMETER_NAMES
  ]) {
    const constant = WEBGL_CONSTANTS[name];
    protectedProfile.parameters[name] = normalizeWebGlParameter(
      constant,
      nativeProfile.parameters[name],
      profile,
      'webgl'
    );
  }

  for (const name of Object.keys(SHADER_PRECISION_CONSTANTS)) {
    if (name === 'VERTEX_SHADER' || name === 'FRAGMENT_SHADER') {
      continue;
    }

    protectedProfile.shaderPrecision[name] = normalizeShaderPrecision(
      nativeProfile.shaderPrecision[name],
      profile,
      SHADER_PRECISION_CONSTANTS[name]
    );
  }

  return protectedProfile;
}

module.exports = {
  WEBGL_CONSTANTS,
  SHADER_PRECISION_CONSTANTS,
  DEFAULT_WEBGL_PROFILE,
  cloneWebGlProfile,
  normalizeExtensionList,
  normalizeShaderPrecision,
  normalizeWebGlParameter,
  createMockNativeProfile,
  normalizeMockWebGlProfile
};
