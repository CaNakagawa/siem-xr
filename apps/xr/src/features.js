// What this headset may use, from GET /api/me `features` (V1 profile and the device's grants).
// The palm menu and the 2D toolbar show only these, and runMenu refuses the rest. Kept out of
// main.js so the rules can be tested without a scene.

/** Menu action -> feature it needs. */
export const GATED_ACTIONS = { ai: 'ai', 'voice:toggle': 'voice', desktop: 'desktop', shell: 'shell' };
const EVERYTHING = { ai: true, voice: true, desktop: true, shell: true };

/**
 * @param {{ fetchMe: () => Promise<any>, menu: { setFeatures(f: object|null): void }, guide: { active: boolean },
 *   toolbar?: Record<string, { hidden: boolean } | null>, onChange?: () => void }} options
 */
export function createFeatureGate({ fetchMe, menu, guide, toolbar = {}, onChange = () => {} }) {
  let features = null; // null: an older gateway that sends none; everything stays visible
  const gate = {
    get current() { return features; },
    /** False only when the gateway said this headset may not use what the action needs. */
    allows(action) {
      const needed = GATED_ACTIONS[action];
      return !needed || !features || Boolean(features[needed]);
    },
    /** Rebuild the menu for the current features and the first-run guide. */
    apply() {
      menu.setFeatures(features || guide.active ? { ...(features || EVERYTHING), guide: guide.active } : null);
      onChange();
    },
    async load() {
      let allowed;
      try { ({ features: allowed } = await fetchMe()); } catch { return null; }
      if (!allowed) return null;
      features = allowed;
      for (const [key, element] of Object.entries(toolbar)) if (element) element.hidden = !allowed[key];
      gate.apply();
      return features;
    },
  };
  return gate;
}
