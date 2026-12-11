// Query every configured source once and print what the gateway would see. Use it after
// filling in .env, before pairing a headset: it shows connection, authentication, and
// field-mapping problems directly.
//
//   npm run check

import { loadConfig, loadEnvironment } from '../services/gateway/src/config.mjs';
import { buildConnectors } from '../services/gateway/src/server.mjs';

const env = { SIEMXR_ADMIN_TOKEN: 'x'.repeat(32), ...loadEnvironment(process.env).env };
const config = loadConfig(env);
let failed = false;
for (const connector of buildConnectors(config)) {
  const started = Date.now();
  try {
    const alerts = await connector.fetchAlerts({ lookbackMinutes: config.lookbackMinutes, limit: 500 });
    console.log(`${connector.name}: ${alerts.length} alerts in ${Date.now() - started} ms (last ${config.lookbackMinutes} min)`);
    const sample = alerts[0];
    if (sample) {
      console.log(`  newest: [${sample.severity}] ${sample.title}`);
      console.log(`  entities: ${sample.entities.map((entity) => `${entity.type}=${entity.value}`).join(', ') || 'none mapped'}`);
      console.log(`  techniques: ${sample.techniques.join(', ') || 'none mapped'}`);
      const unmapped = alerts.filter((alert) => alert.entities.length === 0).length;
      if (unmapped) console.log(`  warning: ${unmapped} alert(s) have no entities; check the field names in docs/CONNECTORS.md`);
    }
  } catch (error) {
    failed = true;
    console.log(`${connector.name}: ERROR ${error.message}`);
  }
}
process.exit(failed ? 1 : 0);
