// Read-only preflight for the owner's loopback gateway. No credentials or config files.
import { checkBuild } from './inputs.mjs';

const port = Number(process.argv[2] || 8780);
if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('Supply a loopback TCP port from 1 to 65535.');
try {
  console.log(await checkBuild('http://127.0.0.1:' + port));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
