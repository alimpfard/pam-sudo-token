#ifndef SUDO_TOKEN_COMMON_H
#define SUDO_TOKEN_COMMON_H

#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TOKEN_DIR "/run/sudo-tokens"
#define HASH_HEX_LEN 64

static int hash_token(char const* token, char* out_hex, size_t out_len)
{
    unsigned char hash[32];
    unsigned int hash_len = 0;

    if (out_len < HASH_HEX_LEN + 1)
        return 0;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx)
        return 0;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 || EVP_DigestUpdate(ctx, token, strlen(token)) != 1 || EVP_DigestFinal_ex(ctx, hash, &hash_len) != 1) {
        EVP_MD_CTX_free(ctx);
        return 0;
    }
    EVP_MD_CTX_free(ctx);

    for (unsigned int i = 0; i < hash_len; i++)
        snprintf(out_hex + i * 2, 3, "%02x", hash[i]);
    out_hex[HASH_HEX_LEN] = '\0';

    return 1;
}

static char* read_env_from_proc(pid_t pid, char const* varname)
{
    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/environ", (int)pid);

    int fd = open(proc_path, O_RDONLY);
    if (fd < 0)
        return NULL;

    char* buf = malloc(131072);
    if (!buf) {
        close(fd);
        return NULL;
    }

    ssize_t total = 0;
    ssize_t n;
    while (total < 131072 && (n = read(fd, buf + total, 131072 - total)) > 0)
        total += n;
    close(fd);

    if (total <= 0) {
        free(buf);
        return NULL;
    }

    size_t varlen = strlen(varname);
    char* result = NULL;

    for (ssize_t i = 0; i < total;) {
        char* entry = buf + i;
        size_t entry_len = strnlen(entry, total - i);

        if (entry_len > varlen + 1 && memcmp(entry, varname, varlen) == 0 && entry[varlen] == '=') {
            result = strdup(entry + varlen + 1);
            break;
        }

        i += entry_len + 1;
    }

    free(buf);
    return result;
}

#endif
