# Quest 3 setup

`./install.sh quest` does everything on this page for the USB case ([INSTALL.md](INSTALL.md)). Read on if you want to do it by hand, or to connect over Wi-Fi with HTTPS.

WebXR only runs on HTTPS or `http://localhost`. The simplest setup forwards the headset's `localhost:8780` to the gateway with `adb reverse`. The gateway stays on loopback and needs no certificate.

## Option A: adb reverse (recommended)

1. Turn on developer mode (see [INSTALL.md](INSTALL.md#2-prepare-the-quest-3-once)).
2. Install adb on the computer, for example `sudo apt install adb`.
3. Connect the headset with USB and accept **Allow USB debugging**.
4. Forward the port:

   ```bash
   adb devices                      # the Quest should be listed as "device"
   adb reverse tcp:8780 tcp:8780
   ```

5. Start the gateway (`npm start`) and create a code:

   ```bash
   npm run pair -- --name quest3
   ```

6. In the Quest Browser, open `http://localhost:8780` and enter the code.
7. Press **Enter mixed reality**.

To drop the cable: `adb tcpip 5555`, unplug, `adb connect <headset-ip>:5555`, then run `adb reverse` again. The forwarding stops when adb disconnects or the headset sleeps.

## Option B: HTTPS on your local network

Use this when you cannot use adb. It takes more setup.

The gateway refuses to listen on a non-loopback address without TLS. Otherwise session cookies and alerts would cross the network in clear text.

### 1. Create a certificate

The certificate must name the exact IP address or DNS name the Quest will open.

```bash
scripts/gateway-cert.sh 10.0.0.20
```

This creates a small certificate authority in `~/.config/siem-xr/tls`, limited to that one address, and a server certificate valid for 397 days. It prints the CA fingerprint, the `adb push` command and the lines to add to `.env`. Run it again to renew the server certificate. The CA is kept, so the headset does not need it again.

Private keys stay on the computer. Only the CA's public certificate goes to the headset.

### 2. Install the CA on the Quest

1. Copy the public certificate to the headset:

   ```bash
   adb push gateway-ca.crt /sdcard/Download/gateway-ca.crt
   ```

2. Open the Android settings app on the headset:

   ```bash
   adb shell monkey -p com.android.settings -v 2
   ```

3. Go to **Security and privacy > Encryption and credentials > Install a certificate > CA certificate**, and choose the file from Downloads. Check that the name matches the CA you created.
4. Open the gateway's HTTPS address in the Quest Browser. It should load without a certificate warning.

Menu names can change between Horizon OS versions. Remove the CA under **User credentials** when you no longer need it.

### 3. Configure and start the gateway

Add these lines to `.env`, with your own address and paths:

```dotenv
SIEMXR_HOST=10.0.0.20
SIEMXR_PORT=8780
SIEMXR_TLS_CERT=/path/to/gateway.crt
SIEMXR_TLS_KEY=/path/to/gateway.key
SIEMXR_PUBLIC_ORIGIN=https://10.0.0.20:8780
```

Allow port 8780 only from the Quest's address, then start the gateway:

```bash
sudo ufw allow from 10.0.0.31 to any port 8780 proto tcp
./install.sh start
./install.sh qr
```

When bound to a LAN address, the gateway also listens on `127.0.0.1` for the admin API, so `pair`, `devices` and `revoke` still work on the computer.

Open `https://10.0.0.20:8780` in the Quest Browser and pair.

Do not set up port forwarding on your router. Remove the firewall rule when you are done:

```bash
sudo ufw delete allow from 10.0.0.31 to any port 8780 proto tcp
```

## Without a headset

- **Desktop browser:** open `http://127.0.0.1:8780`. Drag to turn, scroll to move, click to select, M for the menu.
- **Emulator:** Meta's Immersive Web Emulator extension for Chrome and Edge simulates a Quest.
- **Debugging:** with adb connected, open `chrome://inspect` on the computer to see the Quest Browser console.

## Troubleshooting

| Problem | Fix |
|---|---|
| "WebXR needs HTTPS or localhost" | You opened the page by IP over HTTP. Use `adb reverse` and `http://localhost:8780`, or option B. |
| Pairing code not accepted | Codes work once and expire after 10 minutes. After 10 wrong tries, wait 10 minutes. |
| The pairing screen comes back | The session expired or the device was revoked. Pair again. |
| Blank room, no 3D | Reload the page. If it persists, check that `apps/xr/vendor/three.module.min.js` exists. |
| Mixed reality goes black or freezes a few seconds after you enter it | The headset is outside its saved boundary. Entering mixed reality outside it opens the boundary (Guardian) setup, which pauses the browser's view, and Quest Browser often does not resume it. Create a boundary where you sit (a stationary one is enough), then enter again. After 15 seconds without a picture the page ends the session itself and shows this advice. |
