// Analyst preferences (the Settings dialog of the web view). They live in this browser only
// (localStorage, cleared at sign-out like every siemxr.* key) and never reach the gateway.
// No three.js import, so node:test can load it.
//
// Mode: "normal" shows live alerts only. "training" adds the labelled example alerts under their
// own EXAMPLES tab and replays the first-run guide: the examples exist only in training mode.

export const PREFS_EVENT = 'siemxr:prefs';

export const PREF_KEYS = {
  mode: 'siemxr.mode',
  palette: 'siemxr.palette',
  textScale: 'siemxr.textScale',
  severity: 'siemxr.minSeverity',
  source: 'siemxr.source',
  lang: 'siemxr.lang',
};

export const CHOICES = {
  mode: ['normal', 'training'],
  palette: ['default', 'colorblind', 'contrast'],
  textScale: ['100', '115', '130'],
  severity: ['all', 'high', 'critical'],
  lang: ['en', 'pt-BR'],
};

export const DEFAULTS = { mode: 'normal', palette: 'default', textScale: '100', severity: 'all', source: 'all', lang: 'en' };

/**
 * Severity colours. "colorblind" uses the Okabe-Ito colours, which stay apart for the common
 * colour-vision deficiencies; "contrast" is brighter on the dark room. The severity shapes
 * (hexagon, triangle, square, circle) still tell the levels apart in every palette.
 */
export const PALETTES = {
  default: { critical: '#ff7989', high: '#ff8a3d', medium: '#ffc94d', low: '#79bdff' },
  colorblind: { critical: '#cc79a7', high: '#e69f00', medium: '#f0e442', low: '#56b4e9' },
  contrast: { critical: '#ff4d6d', high: '#ff9a3c', medium: '#ffe14d', low: '#8fd3ff' },
};

const valid = (key, value) => (key === 'source' ? /^[a-z]{2,16}$/.test(String(value || '')) : CHOICES[key]?.includes(value));

/** The saved preferences, each one checked; anything missing or unknown is its default. */
export function readPrefs(storage) {
  const out = { ...DEFAULTS };
  for (const [key, name] of Object.entries(PREF_KEYS)) {
    let value = null;
    try { value = storage?.getItem(name); } catch { /* storage unavailable */ }
    if (valid(key, value)) out[key] = value;
  }
  return out;
}

/** Save the given preferences (unknown keys and values are refused) and return the result. */
export function writePrefs(storage, changes) {
  for (const [key, value] of Object.entries(changes)) {
    if (!PREF_KEYS[key]) throw new Error(`unknown preference ${key}`);
    if (!valid(key, value)) throw new Error(`${key}: ${value} is not one of ${(CHOICES[key] || ['a source name']).join(', ')}`);
  }
  for (const [key, value] of Object.entries(changes)) {
    try { storage?.setItem(PREF_KEYS[key], value); } catch { /* private mode: kept for this page only */ }
  }
  return readPrefs(storage);
}

/** Put a palette's colours into `target` (theme.js SEVERITY_COLORS), which every drawing reads. */
export function applyPalette(target, name) {
  Object.assign(target, PALETTES[name] || PALETTES.default);
  return target;
}
