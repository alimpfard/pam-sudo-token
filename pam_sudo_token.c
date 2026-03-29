#include "common.h"

#include <sys/stat.h>
#include <syslog.h>
#include <time.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

#define PATH_MAX_LEN 512

static int secure_compare(char const* a, char const* b)
{
    size_t len_a = strlen(a);
    size_t len_b = strlen(b);
    size_t len = len_a < len_b ? len_b : len_a;
    unsigned char volatile result = 0;

    result |= (len_a != len_b);

    for (size_t i = 0; i < len; i++) {
        unsigned char ca = (i < len_a) ? (unsigned char)a[i] : 0;
        unsigned char cb = (i < len_b) ? (unsigned char)b[i] : 0;
        result |= ca ^ cb;
    }

    return result == 0;
}

static int validate_token_file(char const* path)
{
    struct stat st;

    if (stat(path, &st) != 0)
        return 0;

    if (st.st_uid != 0 || st.st_gid != 0)
        return 0;

    if ((st.st_mode & 0777) != 0600)
        return 0;

    return 1;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t* pamh, int flags, int argc, char const** argv)
{
    char const* user = NULL;
    char* token_env = NULL;
    char token_path[PATH_MAX_LEN];
    char file_hash[HASH_HEX_LEN + 1];
    char token_hash[HASH_HEX_LEN + 1];
    long long expiry = 0;
    unsigned int token_flags = 0;
    FILE* fp = NULL;
    int ret = PAM_AUTH_ERR;

    (void)flags;
    (void)argc;
    (void)argv;

    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || user == NULL) {
        syslog(LOG_AUTH | LOG_WARNING, "pam_sudo_token: could not determine user");
        return PAM_AUTH_ERR;
    }

    if (strchr(user, '/') || strchr(user, '.') || strlen(user) > 64) {
        syslog(LOG_AUTH | LOG_WARNING, "pam_sudo_token: suspicious username rejected");
        return PAM_AUTH_ERR;
    }

    {
        char const* env = getenv("SUDO_TOKEN");
        if (env)
            token_env = strdup(env);
    }
    if (token_env == NULL)
        token_env = read_env_from_proc(getpid(), "SUDO_TOKEN");

    if (token_env == NULL || token_env[0] == '\0') {
        free(token_env);
        return PAM_AUTH_ERR;
    }

    if (strlen(token_env) > 256) {
        syslog(LOG_AUTH | LOG_WARNING, "pam_sudo_token: token too long for user %s", user);
        free(token_env);
        return PAM_AUTH_ERR;
    }

    snprintf(token_path, sizeof(token_path), "%s/%s", TOKEN_DIR, user);

    if (!validate_token_file(token_path)) {
        syslog(LOG_AUTH | LOG_WARNING,
            "pam_sudo_token: token file missing or bad permissions for user %s", user);
        goto out;
    }

    fp = fopen(token_path, "r");
    if (fp == NULL)
        goto out;

    memset(file_hash, 0, sizeof(file_hash));

    if (fscanf(fp, "%lld %u %64s", &expiry, &token_flags, file_hash) != 3) {
        syslog(LOG_AUTH | LOG_WARNING,
            "pam_sudo_token: malformed token file for user %s", user);
        fclose(fp);
        goto out;
    }
    fclose(fp);

    time_t now = time(NULL);
    if (now > (time_t)expiry) {
        syslog(LOG_AUTH | LOG_NOTICE,
            "pam_sudo_token: expired token used by user %s", user);
        unlink(token_path);
        goto out;
    }

    if (!hash_token(token_env, token_hash, sizeof(token_hash))) {
        syslog(LOG_AUTH | LOG_ERR,
            "pam_sudo_token: failed to hash token for user %s", user);
        goto out;
    }

    if (!secure_compare(token_hash, file_hash)) {
        syslog(LOG_AUTH | LOG_WARNING,
            "pam_sudo_token: invalid token attempt for user %s", user);
        goto out;
    }

    syslog(LOG_AUTH | LOG_INFO,
        "pam_sudo_token: user %s authenticated via sudo-token (expires in %llds)",
        user, expiry - (long long)now);

    ret = PAM_SUCCESS;

out:
    free(token_env);
    return ret;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t* pamh, int flags, int argc, char const** argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
