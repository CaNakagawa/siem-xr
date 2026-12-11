import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const projectRoot = fileURLToPath(new URL('../../', import.meta.url));
export const threeHash = '08fd7545d13d2c7fb65ab691530a802dafefd638596501854f267d0fb13c39e7';

export async function resolveThree({ root = projectRoot, override = process.env.SIEMXR_PREVIEW_THREE, expected = threeHash } = {}) {
  const paths = override ? [resolve(override)] : [
    join(root, 'apps/xr/vendor/three.module.min.js'),
    join(root, 'scripts/preview/vendor/three.module.min.js'),
    join(root, 'node_modules/three/build/three.module.min.js'),
  ];
  for (const path of paths) {
    let bytes;
    try {
      bytes = await readFile(path);
    } catch (error) {
      if (error.code === 'ENOENT') continue;
      throw error;
    }
    if (createHash('sha256').update(bytes).digest('hex') !== expected) {
      throw Error('Unexpected SHA-256 at ' + path + '. Expected ' + expected + ' for three@0.170.0/build/three.module.min.js.');
    }
    return bytes;
  }
  const error = Error('Missing preview dependency. Supply three@0.170.0/build/three.module.min.js at ' +
    paths.join(' or ') + ', or set SIEMXR_PREVIEW_THREE to the existing file. Expected SHA-256 ' + expected + '.');
  error.code = 'PREVIEW_MODULE_MISSING';
  throw error;
}

export async function checkBuild(base, request = fetch) {
  const readVersion = async path => {
    const response = await request(base + path, { redirect: 'error', signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw Error('Build check failed for ' + path + ' (HTTP ' + response.status + ').');
    const { version } = await response.json();
    if (typeof version !== 'string' || !/^\d+\.\d+\.\d+$/.test(version)) throw Error('Missing or invalid version in ' + path);
    return version;
  };
  const [client, gateway] = await Promise.all([readVersion('/build.json'), readVersion('/api/health')]);
  const record = 'client=' + client + ' gateway=' + gateway;
  if (client !== gateway) throw Error('Build mismatch: ' + record + '. Ask the owner to synchronize the gateway and client.');
  return record;
}
