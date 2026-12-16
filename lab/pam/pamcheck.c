/* pamcheck: one logon through a PAM service, as pamtester does: authenticate,
 * account, open and close a session, answering every prompt with PASSWORD.
 * Usage: pamcheck SERVICE USER PASSWORD. Exit 0 when every step succeeds. */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *password;

static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data) {
    (void)data;
    struct pam_response *r = calloc((size_t)n, sizeof *r);
    if (!r)
        return PAM_BUF_ERR;
    for (int i = 0; i < n; i++) {
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF || msg[i]->msg_style == PAM_PROMPT_ECHO_ON)
            r[i].resp = strdup(password);
        else
            fprintf(stderr, "pam says: %s\n", msg[i]->msg);
    }
    *resp = r;
    return PAM_SUCCESS;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s SERVICE USER PASSWORD\n", argv[0]);
        return 2;
    }
    password = argv[3];
    struct pam_conv c = {conv, NULL};
    pam_handle_t *h = NULL;
    int rc = pam_start(argv[1], argv[2], &c, &h);
    if (rc != PAM_SUCCESS) {
        printf("%s pam_start: %s\n", argv[1], pam_strerror(h, rc));
        return 1;
    }
    const char *steps[] = {"authenticate", "acct_mgmt", "open_session", "close_session"};
    for (int i = 0; i < 4 && rc == PAM_SUCCESS; i++) {
        switch (i) {
        case 0: rc = pam_authenticate(h, 0); break;
        case 1: rc = pam_acct_mgmt(h, 0); break;
        case 2: rc = pam_open_session(h, 0); break;
        default: rc = pam_close_session(h, 0); break;
        }
        printf("%s %s %s: %s\n", argv[1], argv[2], steps[i], pam_strerror(h, rc));
    }
    pam_end(h, rc);
    return rc == PAM_SUCCESS ? 0 : 1;
}
