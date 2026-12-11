// Pairing and the snapshot list use only same-origin modules. Load the 3D scene after pairing.
import { desktopController } from './desktop.js';
import { api } from './api.js';

import { paintAlert } from './alert-canvas.js';
import { SEVERITY_COLORS } from './scene/theme.js';
import { PREFS_EVENT, PALETTES, applyPalette, readPrefs, writePrefs } from './prefs.js';
import { availableTabs, forMode } from './source-filter.js';
import { GUIDE_KEY } from './firstrun.js';
import { watchPage } from './i18n.js';

/**
 * Sign-out leaves nothing of the session in this browser (0.9.7): the per-headset layout (which
 * holds graph node ids such as IPs and host names) and the room preferences are removed.
 */
export function forgetLocal(page) {
  try {
    const storage = page?.localStorage;
    if (!storage) return;
    for (const key of Object.keys(storage)) if (key.startsWith('siemxr.')) storage.removeItem(key);
    page.sessionStorage?.clear();
  } catch { /* storage unavailable: nothing was kept */ }
}

export async function bootstrap({
  doc = document,
  gateway = api,
  loadRoom = () => import('./main.js'),
  reload = () => location.reload(),
  page = doc.defaultView,
} = {}) {
  // Remove the bearer fragment before the first request or any third-party 3D module loads.
  const fragment = page?.location.hash || '';
  const scanning = fragment.startsWith('#pair=');
  if (scanning) page.history.replaceState(null,'',page.location.pathname+page.location.search);
  const byId = (id) => doc.getElementById(id);
  const toolbar = byId('toolbar');
  const toolbarStatus = byId('toolbar-status');
  const pairing = byId('pairing');
  const fallback = byId('fallback');
  const list = byId('snapshot-alerts');
  const feedback = byId('snapshot-status');
  const refresh = byId('refresh-list');

  // Preferences that must be in place before anything is drawn: severity colours, text size.
  const storage = (() => { try { return page?.localStorage || null; } catch { return null; } })();
  let prefs = readPrefs(storage);
  applyPalette(SEVERITY_COLORS, prefs.palette);
  const applyTextScale = () => { if (doc.documentElement?.style) doc.documentElement.style.fontSize = prefs.textScale === '100' ? '' : `${prefs.textScale}%`; };
  applyTextScale();
  // Page language: English, or Português (Brasil) for the page (the room's own text stays English).
  watchPage(doc, prefs.lang);
  let trainingAvailable = true;
  const announce = (detail) => page?.dispatchEvent?.(new page.CustomEvent(PREFS_EVENT, { detail }));
  // Mode (training adds the simulated example alerts) is chosen only in Settings; the toolbar
  // shows a TRAINING badge while it is on.
  function showMode() {
    const badge = byId('training-badge');
    if (badge) badge.hidden = prefs.mode !== 'training';
  }

  const loading=byId('loading');
  let desktop;
  const ready=()=>{loading.hidden=true;};

  function showPairing() {
    ready();
    list.replaceChildren();
    feedback.textContent = '';
    fallback.hidden = true;
    toolbar.hidden = true;
    pairing.hidden = false;
    // Single sign-on (0.9.7): offer it when the gateway has it; hide the code form when codes are off.
    gateway.health?.().then((health) => {
      const sso = byId('sso-login');
      if (sso) sso.hidden = !health.sso;
      if (health.codePairing === false) {
        for (const id of ['pairing-hint', 'pairing-host-help', 'pairing-label', 'pairing-code', 'pairing-submit']) { const el = byId(id); if (el) { el.hidden = true; el.required = false; } }
        const title = pairing.querySelector('h1');
        if (title) title.textContent = 'Sign in';
      }
    }).catch(() => {});
    byId('pairing-code').value = '';
    byId('pairing-code').focus();
  }

  async function refreshSnapshot() {
    if (refresh.disabled) return;
    refresh.disabled = true;
    list.replaceChildren();
    toolbarStatus.textContent = 'Loading snapshot…';
    feedback.textContent = '';
    try {
      const { alerts: all } = await gateway.alerts();
      const alerts = forMode(all, prefs.mode === 'training'); // the examples only in training mode
      for (const alert of alerts) {
        const item = doc.createElement('li');
        item.style.setProperty('--sev', SEVERITY_COLORS[alert.severity]);
        const canvas = doc.createElement('canvas');
        paintAlert(canvas, alert, true);
        item.append(canvas);
        list.append(item);
      }
      toolbarStatus.textContent = 'Read-only snapshot';
      feedback.textContent = (alerts.length ? alerts.length + ' alerts' : 'No alerts returned') + ' · Retrieved ' + new Date().toLocaleTimeString();
    } catch (error) {
      list.replaceChildren();
      if (error.status === 401) {
        showPairing();
      } else {
        toolbarStatus.textContent = 'Snapshot unavailable';
        feedback.textContent = 'Could not retrieve alerts. Refresh to try again.';
      }
    } finally {
      refresh.disabled = false;
    }
  }

  async function openView() {
    if (!desktop && typeof window !== 'undefined' && doc === window.document) desktop = desktopController();
    loading.hidden=false;
    pairing.hidden = true;
    toolbar.hidden = false;
    toolbarStatus.textContent = 'Loading room…';
    // Toolbar buttons for host access only when this headset may use them (also without 3D).
    gateway.me?.().then(({ features }) => {
      if (!features) return;
      byId('open-desktop').hidden = !features.desktop;
      byId('open-shell').hidden = !features.shell;
      trainingAvailable = features.training !== false;
    }).catch(() => {});
    try {
      const { startRoom } = await loadRoom();
      startRoom(ready,desktop);
    } catch {
      ready();
      byId('hint').hidden = true;
      byId('enter-xr').disabled = true;
      byId('enter-xr').textContent = '3D unavailable';
      fallback.hidden = false;
      byId('fallback-heading').focus();
      await refreshSnapshot();
    }
  }

  // ---- Settings dialog (web view, after sign-in) ----

  const dialog = byId('settings');
  const form = byId('settings-form');
  const status = byId('settings-status');
  function previewPalette(name) {
    const box = byId('palette-preview');
    if (!box) return;
    box.replaceChildren(...['critical', 'high', 'medium', 'low'].map((level) => {
      const chip = doc.createElement('span');
      chip.textContent = level;
      chip.style.background = PALETTES[name][level];
      return chip;
    }));
  }
  async function openSettings() {
    prefs = readPrefs(storage);
    status.textContent = '';
    for (const radio of form.querySelectorAll('input[name="mode"]')) radio.checked = radio.value === prefs.mode;
    byId('mode-help').hidden = trainingAvailable;
    byId('pref-palette').value = prefs.palette;
    byId('pref-text').value = prefs.textScale;
    byId('pref-severity').value = prefs.severity;
    if (byId('pref-lang')) byId('pref-lang').value = prefs.lang;
    previewPalette(prefs.palette);
    // Start-on-tab offers only the configured sources (and EXAMPLES in training mode).
    const select = byId('pref-source');
    let tabs = [{ id: 'all', label: 'ALL' }];
    try { tabs = availableTabs((await gateway.sources()).sources, { training: prefs.mode === 'training' }); } catch { /* offline: ALL only */ }
    select.replaceChildren(...tabs.map((tab) => Object.assign(doc.createElement('option'), { value: tab.id, textContent: tab.label })));
    select.value = tabs.some((tab) => tab.id === prefs.source) ? prefs.source : 'all';
    if (typeof dialog.showModal === 'function') dialog.showModal(); else dialog.setAttribute('open', '');
  }
  const closeSettings = () => { if (typeof dialog.close === 'function') dialog.close(); else dialog.removeAttribute('open'); };
  byId('open-settings')?.addEventListener('click', () => { void openSettings(); });
  byId('settings-cancel')?.addEventListener('click', closeSettings);
  byId('pref-palette')?.addEventListener('change', (event) => previewPalette(event.target.value));
  form?.addEventListener('submit', (event) => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(form).entries());
    const before = prefs;
    try {
      prefs = writePrefs(storage, { mode: data.mode || prefs.mode, palette: data.palette, textScale: data.textScale, severity: data.severity, source: data.source || 'all', lang: data.lang || prefs.lang });
    } catch (error) {
      status.textContent = error.message;
      return;
    }
    const changed = Object.keys(prefs).filter((key) => prefs[key] !== before[key]);
    showMode();
    applyTextScale();
    closeSettings();
    // The room draws its card textures once: a new palette takes effect on a fresh page.
    // A new language redraws everything in it, the drawn detail panel included: a fresh page too.
    if (changed.includes('palette') || changed.includes('lang')) { reload(); return; }
    announce({ prefs, changed });
    if (!fallback.hidden) void refreshSnapshot();
  });
  // Room commands; without the 3D room they act on the saved state directly.
  byId('settings-reset-layout')?.addEventListener('click', () => {
    announce({ prefs, command: 'layout:reset' });
    try { storage?.removeItem('siemxr.layout.v1'); } catch { /* nothing kept */ }
    status.textContent = 'Room layout reset.';
  });
  byId('settings-replay-guide')?.addEventListener('click', () => {
    try { storage?.removeItem(GUIDE_KEY); } catch { /* nothing kept */ }
    announce({ prefs, command: 'guide:replay' });
    status.textContent = 'The guide starts again in the room.';
  });
  showMode();

  refresh.addEventListener('click', refreshSnapshot);
  byId('pairing-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const submit = byId('pairing-submit');
    if (submit.disabled) return;
    submit.disabled = true;
    const errorText = byId('pairing-error');
    errorText.textContent = '';
    try {
      await gateway.pair(byId('pairing-code').value.replace(/\s/g, ''));
      byId('pairing-code').value = '';
      await openView();
    } catch (error) {
      errorText.textContent = error.code === 'invalid_code'
        ? 'Code not accepted. Codes work once and expire after 10 minutes.'
        : 'Pairing failed. Check the gateway connection and try again.';
    } finally {
      submit.disabled = false;
    }
  });

  byId('logout').addEventListener('click', async () => {
    const logout = byId('logout');
    if (logout.disabled) return;
    logout.disabled = true;
    const errorText = byId('session-error');
    errorText.hidden = true;
    try {
      await gateway.logout();
      forgetLocal(page);
      reload();
    } catch (error) {
      if (error.status === 401) {
        forgetLocal(page);
        reload();
        return;
      }
      errorText.textContent = 'Sign-out failed. Please retry.';
      errorText.hidden = false;
      logout.disabled = false;
    }
  });

  try {
    if (scanning) {
      const invite=fragment.slice(6);
      if (!/^[A-Za-z0-9_-]{43}$/.test(invite)) throw Object.assign(Error(),{status:401});
      const grant=await gateway.pairInvite(invite);
      await openView();
      if (grant.desktop && desktop) {
        await desktop.open(false);
        if (desktop.canConnect) void desktop.start();
      }
      return;
    }
    await gateway.me();
  } catch (error) {
    if (error.status === 401 || (scanning && error.status === 429)) {
      showPairing();
      if (scanning) byId('pairing-error').textContent = error.status === 429
        ? 'Too many attempts. Wait 10 minutes before retrying.'
        : 'QR invite expired, invalid or already used. Generate a new QR on the gateway or enter a pairing code.';
    }
    else { ready(); byId('gateway-error').hidden = false; }
    return;
  }
  await openView();
}

if (typeof document !== 'undefined') {
  if ('serviceWorker' in navigator && window.isSecureContext) {
    navigator.serviceWorker.register('sw.js').catch((error) => console.warn('Service worker not registered:', error.message));
  }
  bootstrap();
}
