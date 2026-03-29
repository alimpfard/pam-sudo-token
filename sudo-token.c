#include "common.h"

#include <openssl/rand.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#define TOKEN_BYTES 32

#define TOKEN_FLAG_GRANT (1 << 0)

static void die(char const* msg)
{
    fprintf(stderr, "sudo-token: error: %s\n", msg);
    exit(1);
}

static void require_root(void)
{
    if (geteuid() != 0)
        die("must be run as root (use sudo)");
}

static int get_caller_token_flags(char const* user)
{
    char* token = read_env_from_proc(getppid(), "SUDO_TOKEN");
    if (!token)
        return -1;

    if (token[0] == '\0') {
        free(token);
        return -1;
    }

    char token_hash[HASH_HEX_LEN + 1];
    if (!hash_token(token, token_hash, sizeof(token_hash))) {
        OPENSSL_cleanse(token, strlen(token));
        free(token);
        return -1;
    }

    OPENSSL_cleanse(token, strlen(token));
    free(token);

    char token_path[512];
    snprintf(token_path, sizeof(token_path), "%s/%s", TOKEN_DIR, user);

    FILE* fp = fopen(token_path, "r");
    if (!fp)
        return -1;

    long long expiry;
    unsigned int flags;
    char file_hash[HASH_HEX_LEN + 1];
    if (fscanf(fp, "%lld %u %64s", &expiry, &flags, file_hash) != 3) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    time_t now = time(NULL);
    if (now > (time_t)expiry)
        return -1;

    if (strlen(token_hash) != strlen(file_hash))
        return -1;

    unsigned char volatile result = 0;
    for (size_t i = 0; i < strlen(token_hash); i++)
        result |= (unsigned char)token_hash[i] ^ (unsigned char)file_hash[i];

    if (result != 0)
        return -1;

    return (int)flags;
}

static void ensure_token_dir(void)
{
    struct stat st;
    if (stat(TOKEN_DIR, &st) == 0)
        return;

    if (mkdir(TOKEN_DIR, 0700) != 0)
        die("failed to create " TOKEN_DIR);
    if (chown(TOKEN_DIR, 0, 0) != 0)
        die("failed to chown " TOKEN_DIR);
}

static long parse_duration(char const* input)
{
    char* end = NULL;
    long num = strtol(input, &end, 10);

    if (num <= 0 || end == input)
        return 0;

    switch (*end) {
    case '\0':
    case 's':
    case 'S':
        return num;
    case 'm':
    case 'M':
        return num * 60;
    case 'h':
    case 'H':
        return num * 3600;
    default:
        return 0;
    }
}

static char const* resolve_user(char const* user_arg)
{
    if (user_arg)
        return user_arg;

    char const* sudo_user = getenv("SUDO_USER");
    if (sudo_user && sudo_user[0])
        return sudo_user;

    struct passwd* pw = getpwuid(getuid());
    if (pw)
        return pw->pw_name;

    die("could not determine user");
    return NULL;
}

static int validate_username(char const* user)
{
    if (!user || !user[0] || strlen(user) > 64)
        return 0;
    for (char const* p = user; *p; p++) {
        if (*p == '/' || *p == '.')
            return 0;
    }
    return 1;
}

static void cmd_grant(int argc, char** argv)
{
    char const* duration_str = "5m";
    char const* user_arg = NULL;
    unsigned int new_flags = 0;

    for (int i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "--duration") == 0 || strcmp(argv[i], "-d") == 0) && i + 1 < argc)
            duration_str = argv[++i];
        else if ((strcmp(argv[i], "--user") == 0 || strcmp(argv[i], "-u") == 0) && i + 1 < argc)
            user_arg = argv[++i];
        else if (strcmp(argv[i], "--can-grant") == 0)
            new_flags |= TOKEN_FLAG_GRANT;
        else {
            fprintf(stderr, "sudo-token: unknown option: %s\n", argv[i]);
            exit(1);
        }
    }

    char const* user = resolve_user(user_arg);
    if (!validate_username(user))
        die("invalid username");

    int caller_flags = get_caller_token_flags(user);
    if (caller_flags >= 0 && !(caller_flags & TOKEN_FLAG_GRANT))
        die("current token does not have grant permission");

    long seconds = parse_duration(duration_str);
    if (seconds <= 0)
        die("invalid duration (use e.g. 5m, 30s, 2h)");

    time_t expiry = time(NULL) + seconds;

    unsigned char raw_token[TOKEN_BYTES];
    if (RAND_bytes(raw_token, TOKEN_BYTES) != 1)
        die("failed to generate random token");

    char token_hex[TOKEN_BYTES * 2 + 1];
    for (int i = 0; i < TOKEN_BYTES; i++)
        snprintf(token_hex + i * 2, 3, "%02x", raw_token[i]);
    token_hex[TOKEN_BYTES * 2] = '\0';

    char token_hash[HASH_HEX_LEN + 1];
    if (!hash_token(token_hex, token_hash, sizeof(token_hash)))
        die("failed to hash token");

    ensure_token_dir();

    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp.XXXXXX", TOKEN_DIR);

    int fd = mkstemp(tmp_path);
    if (fd < 0)
        die("failed to create temp file");

    if (fchmod(fd, 0600) != 0 || fchown(fd, 0, 0) != 0) {
        unlink(tmp_path);
        close(fd);
        die("failed to set token file permissions");
    }

    dprintf(fd, "%lld %u %s\n", (long long)expiry, new_flags, token_hash);
    close(fd);

    char token_path[512];
    snprintf(token_path, sizeof(token_path), "%s/%s", TOKEN_DIR, user);

    if (rename(tmp_path, token_path) != 0) {
        unlink(tmp_path);
        die("failed to install token file");
    }

    char expiry_buf[64];
    struct tm* tm = localtime(&expiry);
    strftime(expiry_buf, sizeof(expiry_buf), "%Y-%m-%d %H:%M:%S", tm);

    fprintf(stderr, "sudo-token: token granted for user '%s'\n", user);
    fprintf(stderr, "sudo-token: expires: %s (%ld seconds)\n", expiry_buf, seconds);
    fprintf(stderr, "\nsudo-token: SUDO_TOKEN=");
    puts(token_hex);
    fprintf(stderr, "\n");

    OPENSSL_cleanse(raw_token, sizeof(raw_token));
    OPENSSL_cleanse(token_hex, sizeof(token_hex));
}

static void cmd_revoke(int argc, char** argv)
{
    char const* user_arg = NULL;

    for (int i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "--user") == 0 || strcmp(argv[i], "-u") == 0) && i + 1 < argc)
            user_arg = argv[++i];
        else {
            fprintf(stderr, "sudo-token: unknown option: %s\n", argv[i]);
            exit(1);
        }
    }

    char const* user = resolve_user(user_arg);
    if (!validate_username(user))
        die("invalid username");

    char token_path[512];
    snprintf(token_path, sizeof(token_path), "%s/%s", TOKEN_DIR, user);

    if (unlink(token_path) == 0)
        fprintf(stderr, "sudo-token: token revoked for user '%s'\n", user);
    else
        fprintf(stderr, "sudo-token: no active token for user '%s'\n", user);
}

static void cmd_status(int argc, char** argv)
{
    char const* user_arg = NULL;

    for (int i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "--user") == 0 || strcmp(argv[i], "-u") == 0) && i + 1 < argc)
            user_arg = argv[++i];
        else {
            fprintf(stderr, "sudo-token: unknown option: %s\n", argv[i]);
            exit(1);
        }
    }

    char const* user = resolve_user(user_arg);
    if (!validate_username(user))
        die("invalid username");

    char token_path[512];
    snprintf(token_path, sizeof(token_path), "%s/%s", TOKEN_DIR, user);

    FILE* fp = fopen(token_path, "r");
    if (!fp) {
        fprintf(stderr, "sudo-token: no active token for user '%s'\n", user);
        exit(1);
    }

    long long expiry;
    unsigned int flags;
    char hash[HASH_HEX_LEN + 1];
    if (fscanf(fp, "%lld %u %64s", &expiry, &flags, hash) != 3) {
        fclose(fp);
        die("malformed token file");
    }
    fclose(fp);

    time_t now = time(NULL);
    if (now > (time_t)expiry) {
        fprintf(stderr, "sudo-token: token for user '%s' has EXPIRED\n", user);
        unlink(token_path);
        exit(1);
    }

    long remaining = (long)(expiry - now);
    char expiry_buf[64];
    time_t exp_time = (time_t)expiry;
    struct tm* tm = localtime(&exp_time);
    strftime(expiry_buf, sizeof(expiry_buf), "%Y-%m-%d %H:%M:%S", tm);

    fprintf(stderr, "sudo-token: active token for user '%s'\n", user);
    fprintf(stderr, "sudo-token: expires: %s (%lds remaining)\n", expiry_buf, remaining);
    fprintf(stderr, "sudo-token: flags: %s\n", (flags & TOKEN_FLAG_GRANT) ? "can-grant" : "none");
}

static void usage(void)
{
    fprintf(stderr,
        "Usage: sudo sudo-token {grant|revoke|status}\n"
        "\n"
        "  grant   [-d duration] [-u user] [--can-grant]   Create a token\n"
        "  revoke  [-u user]                               Destroy active token\n"
        "  status  [-u user]                               Check token status\n"
        "\n"
        "  --can-grant   Allow the new token to create further tokens\n"
        "\n"
        "Duration format: <number><unit> where unit is s/m/h (default: 5m)\n");
    exit(1);
}

int main(int argc, char** argv)
{
    if (argc < 2)
        usage();

    require_root();

    char const* cmd = argv[1];

    if (strcmp(cmd, "grant") == 0)
        cmd_grant(argc - 2, argv + 2);
    else if (strcmp(cmd, "revoke") == 0)
        cmd_revoke(argc - 2, argv + 2);
    else if (strcmp(cmd, "status") == 0)
        cmd_status(argc - 2, argv + 2);
    else
        usage();

    return 0;
}
