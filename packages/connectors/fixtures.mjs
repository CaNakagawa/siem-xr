// Synthetic source: serves fixtures/alerts.json without any SIEM, so the gateway and the
// XR app can be developed offline. scripts/load-fixtures.mjs writes the same alerts into
// Splunk and Elasticsearch, which lets you check that both connectors map them identically.

import { readFileSync } from 'node:fs';
import { makeAlert } from '../schema/index.mjs';

export function loadFixtureFile(path) {
  const parsed = JSON.parse(readFileSync(path, 'utf8'));
  if (!Array.isArray(parsed.alerts)) throw new Error(`${path}: expected an "alerts" array`);
  return parsed.alerts;
}

/** Turn one fixture into an Alert, with its time relative to `anchor` (ms since epoch). */
export function fixtureToAlert(fixture, anchor, source = 'fixtures') {
  return makeAlert({
    source,
    sourceRef: fixture.ref,
    title: fixture.title,
    severity: fixture.severity,
    riskScore: fixture.riskScore,
    status: 'open',
    time: new Date(anchor + fixture.offsetMinutes * 60_000).toISOString(),
    rule: fixture.rule,
    techniques: fixture.techniques,
    description: fixture.description,
    // The values that made the rule fire (command line, parent...): like a SIEM with evidence on.
    evidence: fixture.evidence,
    entities: [
      { type: 'user', value: fixture.user },
      { type: 'host', value: fixture.host },
      { type: 'process', value: fixture.process },
      { type: 'file', value: fixture.file },
      { type: 'hash', value: fixture.hash },
      { type: 'ip', value: [fixture.srcIp, fixture.destIp].filter(Boolean) },
      { type: 'domain', value: fixture.domain },
    ],
  });
}

export function createFixtureConnector({ file, anchor = Date.now(), limit, source = 'fixtures' }) {
  const allFixtures = loadFixtureFile(file);
  const fixtures = Number.isInteger(limit) ? allFixtures.slice(0, Math.max(0, limit)) : allFixtures;
  return {
    name: source,
    describe: () => ({ name: source, file, count: fixtures.length }),
    async fetchAlerts() {
      return fixtures.map((fixture) => fixtureToAlert(fixture, anchor, source));
    },
  };
}
