// A single loopback xrdp client. The owner-selected public certificate pins the host.
// fd 3 carries fixed-size RGB frames. stdin carries five-byte input messages.
// With `--login`, fd 4 carries "user\0password\0" once (0.9.1): the client sends them in the RDP
// logon info with autologon, so xrdp signs in without its login screen. They are never in argv
// or the environment, and the buffer is wiped after use.
#include <freerdp/freerdp.h>
#include <freerdp/gdi/gdi.h>
#include <freerdp/input.h>
#include <freerdp/settings.h>
#include <openssl/pem.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { WIDTH = 1024, HEIGHT = 640 };
static X509 *pinned;
static BYTE previous[WIDTH * HEIGHT * 3];
static int first_frame = 1;

static int verify(freerdp *instance, const BYTE *pem, size_t len, const char *host, UINT16 port, DWORD flags) {
    (void)instance; (void)flags;
    if (len > 1024*1024 || strcmp(host, "127.0.0.1") || port != 3389) return 0;
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    X509 *peer = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    int ok = peer && X509_cmp(pinned, peer) == 0;
    X509_free(peer);
    BIO_free(bio);
    return ok ? 2 : 0;
}
static BOOL connected(freerdp *client) { return gdi_init(client, PIXEL_FORMAT_RGB24); }
static void disconnected(freerdp *client) { gdi_free(client); }

static int frame(rdpGdi *gdi, FILE *output) {
    if (!gdi || !gdi->primary_buffer || gdi->width != WIDTH || gdi->height != HEIGHT ||
        gdi->stride < WIDTH * 3) return 0;
    int changed = first_frame;
    for (int y = 0; y < HEIGHT; y++) {
        BYTE *row = previous + y * WIDTH * 3;
        const BYTE *src = gdi->primary_buffer + (size_t)y * gdi->stride;
        if (first_frame || memcmp(row, src, WIDTH * 3)) {
            memcpy(row, src, WIDTH * 3);
            changed = 1;
        }
    }
    first_frame = 0;
    return !changed || (fwrite(previous, 1, sizeof(previous), output) == sizeof(previous) && !fflush(output));
}

static int input(rdpInput *in) {
    BYTE b[5];
    size_t got = 0;
    while (got < sizeof(b)) {
        ssize_t n = read(0, b + got, sizeof(b) - got);
        if (n <= 0) return 0;
        got += (size_t)n;
    }
    UINT16 a = ((UINT16)b[1] << 8) | b[2], v = ((UINT16)b[3] << 8) | b[4];
    if (b[0] == 1 && a < WIDTH && v < HEIGHT)
        return freerdp_input_send_mouse_event(in, PTR_FLAGS_MOVE, a, v) &&
               freerdp_input_send_mouse_event(in, PTR_FLAGS_BUTTON1 | PTR_FLAGS_DOWN, a, v) &&
               freerdp_input_send_mouse_event(in, PTR_FLAGS_BUTTON1, a, v);
    if (b[0] == 2)
        return freerdp_input_send_unicode_keyboard_event(in, 0, a) &&
               freerdp_input_send_unicode_keyboard_event(in, KBD_FLAGS_RELEASE, a);
    if (b[0] == 3 && (a == 0x0f || a == 0x1c || a == 0x0e || a == 0x01))
        return freerdp_input_send_keyboard_event(in, 0, a) &&
               freerdp_input_send_keyboard_event(in, KBD_FLAGS_RELEASE, a);
    return 0;
}

/* Reads "user\0password\0" from fd 4 into the settings; returns 0 on a malformed message. */
static int login(rdpSettings *s) {
    char buf[600];
    size_t got = 0;
    for (;;) {
        ssize_t n = read(4, buf + got, sizeof(buf) - 1 - got);
        if (n < 0) { memset(buf, 0, sizeof(buf)); return 0; }
        if (n == 0) break;
        got += (size_t)n;
        if (got >= sizeof(buf) - 1) { memset(buf, 0, sizeof(buf)); return 0; }
    }
    close(4);
    buf[got] = 0;
    size_t user_len = strnlen(buf, got);
    int ok = user_len > 0 && user_len < 256 && user_len + 1 < got;
    const char *password = buf + user_len + 1;
    size_t password_len = ok ? strnlen(password, got - user_len - 1) : 0;
    ok = ok && password_len > 0 && password_len < 256 && user_len + 1 + password_len + 1 == got &&
         freerdp_settings_set_string(s, FreeRDP_Username, buf) &&
         freerdp_settings_set_string(s, FreeRDP_Password, password) &&
         freerdp_settings_set_bool(s, FreeRDP_AutoLogonEnabled, TRUE);
    memset(buf, 0, sizeof(buf));
    return ok;
}

int main(int argc, char **argv) {
    int with_login = argc == 3 && !strcmp(argv[2], "--login");
    if (argc != 2 && !with_login) return 1;
    FILE *cert = fopen(argv[1], "r");
    if (!cert) return 1;
    pinned = PEM_read_X509(cert, NULL, NULL, NULL);
    fclose(cert);
    FILE *output = fdopen(3, "wb");
    freerdp *client = freerdp_new();
    if (!pinned || !output || !client || !freerdp_context_new(client)) return 1;
    client->PostConnect = connected;
    client->PostDisconnect = disconnected;
    client->VerifyX509Certificate = verify;
    rdpSettings *s = client->context->settings;
    if (!freerdp_settings_set_string(s, FreeRDP_ServerHostname, "127.0.0.1") ||
        !freerdp_settings_set_uint32(s, FreeRDP_ServerPort, 3389) ||
        !freerdp_settings_set_uint32(s, FreeRDP_DesktopWidth, WIDTH) ||
        !freerdp_settings_set_uint32(s, FreeRDP_DesktopHeight, HEIGHT) ||
        !freerdp_settings_set_uint32(s, FreeRDP_ColorDepth, 32) ||
        !freerdp_settings_set_bool(s, FreeRDP_ExternalCertificateManagement, TRUE) ||
        !freerdp_settings_set_bool(s, FreeRDP_NlaSecurity, FALSE) ||
        !freerdp_settings_set_bool(s, FreeRDP_RdpSecurity, FALSE) ||
        !freerdp_settings_set_bool(s, FreeRDP_TlsSecurity, TRUE) ||
        !freerdp_settings_set_bool(s, FreeRDP_RedirectClipboard, FALSE) ||
        (with_login && !login(s)) ||
        !freerdp_connect(client)) return 1;
    struct pollfd keyboard = { .fd = 0, .events = POLLIN };
    double next = 0;
    while (!freerdp_shall_disconnect_context(client->context)) {
        HANDLE handles[64];
        DWORD count = freerdp_get_event_handles(client->context, handles, 64);
        if (!count || WaitForMultipleObjects(count, handles, FALSE, 30) == WAIT_FAILED ||
            !freerdp_check_event_handles(client->context)) break;
        if (poll(&keyboard, 1, 0) > 0 && !input(client->context->input)) break;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        double seconds = now.tv_sec + now.tv_nsec * 1e-9;
        if (seconds >= next) {
            if (!frame(client->context->gdi, output)) break;
            next = seconds + 0.15;
        }
    }
    freerdp_disconnect(client);
    freerdp_context_free(client);
    freerdp_free(client);
    X509_free(pinned);
    return 0;
}
