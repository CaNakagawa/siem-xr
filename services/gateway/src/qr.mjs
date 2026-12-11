// Host terminal only. Use the QR encoder already shipped with npm; no network service sees the link.
import { createRequire } from 'node:module';
import { realpathSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

export function pairingOrigin(raw, port, adb) {
  if (adb) {
    if (raw) throw Error('Choose either a Wi-Fi origin or --adb.');
    return 'http://localhost:' + port;
  }
  if (!raw) throw Error('For Wi-Fi, set SIEMXR_PUBLIC_ORIGIN or pass --origin https://your-gateway. For adb reverse, pass --adb.');
  const url = new URL(raw);
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash)
    throw Error('The Wi-Fi address must be a trusted HTTPS origin with no path, credentials, query or fragment.');
  if (['localhost','127.0.0.1','[::1]','0.0.0.0','[::]'].includes(url.hostname))
    throw Error('Use the headset-reachable gateway hostname for Wi-Fi, or --adb for localhost.');
  return url.origin;
}

export function terminalQR(link) {
  let QR;
  try {
    const load = createRequire(realpathSync(process.env.npm_execpath));
    QR = load('qrcode-terminal/vendor/QRCode');
  } catch {
    const result = spawnSync('qrencode',['-t','ANSIUTF8','-m','4','-l','M'],{input:link,encoding:'utf8'});
    if (result.status === 0) return result.stdout.trimEnd();
    throw Error('Run through npm run pair:qr, or provide the local qrencode command.');
  }
  const qr = new QR(-1,0); // QRCode error correction level M
  qr.addData(link);
  qr.make();
  const size = qr.getModuleCount(), margin = 4;
  const white = (r,c) => r < 0 || c < 0 || r >= size || c >= size || !qr.isDark(r,c);
  const rows = [];
  for (let r=-margin; r<size+margin; r+=2) {
    let line = '';
    for (let c=-margin; c<size+margin; c++) {
      const top = white(r,c), bottom = white(r+1,c);
      line += top ? (bottom ? '█' : '▀') : (bottom ? '▄' : ' ');
    }
    rows.push('\x1b[97;40m'+line+'\x1b[0m');
  }
  return rows.join('\n');
}
