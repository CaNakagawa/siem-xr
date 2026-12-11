# Remote desktop

From the headset you can open the Linux desktop of the gateway computer through xrdp. This feature is optional and Linux only.

## Set up the gateway computer

1. Enable xrdp with TLS and create a Linux account for these sessions. Use an account without production or response privileges.
2. Install a C compiler, pkg-config, and the FreeRDP 3, WinPR 3 and OpenSSL development packages. On Ubuntu:

   ```bash
   sudo apt install build-essential pkg-config freerdp3-dev libwinpr3-dev libssl-dev
   ```

3. Build the helper:

   ```bash
   npm run build:rdp
   ```

   It creates an owner-only executable at `data/rdp-client`. Rebuild it after a FreeRDP upgrade.
4. Start the gateway and pair a device with the remote desktop grant:

   ```bash
   ./install.sh start
   npm run pair -- --name quest3 --analyst <person> --rdp
   ```

The helper connects only to xrdp on `127.0.0.1:3389` and checks the server against `/etc/xrdp/cert.pem` (`SIEMXR_RDP_CERT` to use another file).

## Use it

Choose **Remote desktop** in the menu, then **Connect**. The xrdp login screen appears. Sign in with your Linux account.

- **Desktop browser:** click to focus, then type. Escape closes the panel.
- **Headset:** point and tap, or press with your index finger, to click. Use the panel keyboard to type. **✕ Disconnect** is at the top right.
- The panel is a normal window: move it by its title bar, resize it from the corner, pin it.

To keep the Linux session between visits, close the panel instead of signing out of Linux.

## Sign in without typing on the headset

Typing a password in the headset is awkward. Save the Linux login once on the gateway computer:

```bash
npm run rdp-login              # asks for the user and password (not shown)
npm run rdp-login -- --status  # shows whether a login is saved
npm run rdp-login -- --forget  # deletes it
```

After that, **Connect** signs in by itself, and xrdp returns to the same session each time.

The login is stored in `data/rdp-login` (mode 600). It is passed to the helper over a private pipe, never on the command line, in the environment, to the headset or in logs.

The trade-off: a device with the `--rdp` grant becomes a key to a signed-in desktop. Revoke a lost headset at once.

## Boundaries

- One remote desktop connection per gateway, and only the browser session that opened it can see it or type into it.
- Closing the panel, signing out, revoking the device or stopping the gateway closes the connection.
- Display and basic input only. No audio, files, clipboard or arbitrary shortcuts.
- SIEM credentials are never used for the desktop login.

## Pair with a QR code

1. Run `./install.sh qr --rdp` on the gateway computer. It shows a QR code in the terminal.
2. Scan it with the Quest's system scanner and open the link in the Quest Browser.
3. The app pairs, opens the remote desktop and connects.

The QR code is valid for 10 minutes and works once. Anyone who sees an unused code and can reach the gateway can use it, so show it privately.

## Troubleshooting

**The session closes right after you sign in.** The Linux desktop could not start inside xrdp. Recent Ubuntu releases ship only Wayland GNOME sessions, which xrdp cannot run. Install a light X11 desktop for remote sessions, for example Xfce:

```bash
sudo apt install xfce4 xfce4-terminal
```

Then, as the Linux user who signs in, create `~/.xsession`:

```sh
cat > ~/.xsession <<'XS'
#!/bin/sh
unset WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS
export XDG_SESSION_TYPE=x11 XDG_CURRENT_DESKTOP=XFCE XDG_SESSION_DESKTOP=xfce GDK_BACKEND=x11
exec dbus-run-session -- startxfce4
XS
```

This keeps the remote session separate from your local GNOME login.

**Error dialogs from light-locker or xiccd.** These daemons do not work in a virtual display. Hide them for remote sessions:

```bash
mkdir -p ~/.config/autostart
printf '[Desktop Entry]\nHidden=true\n' > ~/.config/autostart/light-locker.desktop
printf '[Desktop Entry]\nHidden=true\n' > ~/.config/autostart/xiccd.desktop
```

**Your local session picked up remote settings.** From a terminal in the local session, run:

```bash
systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_SESSION_TYPE
```
