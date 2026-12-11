// Connector for the EDR lab manager (../edr-open-source). Reads findings from the admin
// overview endpoint. The admin token can also change the manager, so this connector only
// ever sends GET requests; prefer a read-only token if the manager gains one.

import { makeAlert } from '../schema/index.mjs';
import { checkBaseUrl, loadCa, request } from './lib/http.mjs';

const STATUS_MAP = { needs_review: 'open', investigating: 'acknowledged', resolved_benign: 'closed', resolved_true_positive: 'closed' };

export function mapEdrFinding(finding) {
  const network = finding.remoteAddress ? [finding.remoteAddress] : [];
  return makeAlert({
    source: 'edr-lab',
    sourceRef: finding.id,
    title: finding.kind === 'heuristic'
      ? `Heuristic: ${finding.indicatorValue}`
      : `Indicator match (${finding.indicatorType}): ${finding.imageName || finding.queryName || finding.remoteAddress || 'endpoint'}`,
    severity: finding.severity,
    status: STATUS_MAP[finding.status] || 'open',
    time: finding.lastSeen || finding.firstSeen,
    rule: finding.kind === 'heuristic' ? finding.indicatorValue : `${finding.indicatorSource || 'indicator'}:${finding.indicatorType}`,
    techniques: finding.techniques,
    description: finding.explanation,
    entities: [
      { type: 'host', value: finding.endpointName },
      { type: 'process', value: finding.imageName },
      { type: 'file', value: finding.imagePath },
      { type: 'hash', value: finding.sha256 },
      { type: 'ip', value: network },
      { type: 'domain', value: finding.queryName },
    ],
  });
}

export function createEdrLabConnector(config) {
  const baseUrl = checkBaseUrl(config.url, 'EDR_LAB_URL');
  if (!config.token) throw new Error('EDR_LAB_TOKEN is required');
  const ca = loadCa(config.caFile);
  return {
    name: 'edr-lab',
    describe: () => ({ name: 'edr-lab', url: baseUrl }),
    async fetchAlerts({ lookbackMinutes }) {
      const response = await request(`${baseUrl}/api/v1/admin/overview`, {
        headers: { authorization: `Bearer ${config.token}` },
        ca,
      });
      const since = Date.now() - lookbackMinutes * 60_000;
      return (JSON.parse(response.body).findings || [])
        .filter((finding) => Date.parse(finding.lastSeen || finding.firstSeen) >= since)
        .map(mapEdrFinding);
    },
  };
}
