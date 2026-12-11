// Single import point for three.js 0.170.0, vendored in apps/xr/vendor/ (since 0.6.2) so the
// headset loads nothing from a CDN. The file is build/three.module.min.js from the npm package;
// its SHA-256 is pinned in scripts/preview/inputs.mjs and checked by test/vendor.test.mjs.
export * from '../vendor/three.module.min.js';
