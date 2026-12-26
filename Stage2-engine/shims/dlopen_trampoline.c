#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

#define FFTR_IOCTL_MAGIC 0x46465452UL
#define FFTR_META_MAGIC  0x464654525F4D4554ULL
#define FFTR_BUF_CAP     65536

typedef int (*parser_fn_t)(const uint8_t *buf, size_t len);

struct ff_trampoline_meta {
    uint64_t magic;
    uint64_t buf_ptr;
    uint64_t max_len;
    uint64_t fn_ptr;
    uint64_t lib_base;
};

__attribute__((noinline))
int ff_trampoline_invoke(parser_fn_t fn, const uint8_t *buf, size_t len) {
    return fn(buf, len);
}

static uintptr_t find_lib_base_from_maps(const char *lib_path) {
    const char *base_name = strrchr(lib_path, '/');
    base_name = base_name ? base_name + 1 : lib_path;

    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return 0;

    char line[512];
    uintptr_t found = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, lib_path) || strstr(line, base_name)) {
            unsigned long long start = 0;
            if (sscanf(line, "%llx-", &start) == 1) {
                found = (uintptr_t)start;
                break;
            }
        }
    }
    fclose(fp);
    return found;
}

static parser_fn_t resolve_target_fn(void *handle, const char *lib_path, const char *spec, uintptr_t *out_base) {
    uintptr_t lib_base = find_lib_base_from_maps(lib_path);
    if (out_base) *out_base = lib_base;

    if (strncmp(spec, "rva:", 4) == 0) {
        if (!lib_base) return NULL;
        unsigned long long rva = strtoull(spec + 4, NULL, 0);
        return (parser_fn_t)(lib_base + (uintptr_t)rva);
    }

    void *sym = dlsym(handle, spec);
    if (sym) return (parser_fn_t)sym;

    if (strncmp(spec, "0x", 2) == 0 || strncmp(spec, "0X", 2) == 0) {
        if (!lib_base) return NULL;
        unsigned long long rva = strtoull(spec, NULL, 0);
        return (parser_fn_t)(lib_base + (uintptr_t)rva);
    }
    return NULL;
}

static uint8_t g_fuzz_buf[FFTR_BUF_CAP + 1];

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <lib.so> <symbol|rva:0x...> <input.bin>\n", argv[0]);
        return 2;
    }

    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL);
    if (!handle) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 3;
    }

    uintptr_t lib_base = 0;
    parser_fn_t fn = resolve_target_fn(handle, argv[1], argv[2], &lib_base);
    if (!fn) {
        fprintf(stderr, "resolve_target_fn failed for %s (%s)\n", argv[2], dlerror());
        return 4;
    }

    uint8_t *buf = g_fuzz_buf;
    memset(buf, 0, sizeof(g_fuzz_buf));

    size_t n = 0;
    if (strcmp(argv[3], "-") != 0 && strcmp(argv[3], "none") != 0) {
        FILE *fp = fopen(argv[3], "rb");
        if (!fp) {
            perror("fopen");
            return 5;
        }
        n = fread(buf, 1, FFTR_BUF_CAP, fp);
        fclose(fp);
    }

    struct ff_trampoline_meta meta;
    meta.magic = FFTR_META_MAGIC;
    meta.buf_ptr = (uint64_t)(uintptr_t)buf;
    meta.max_len = (uint64_t)FFTR_BUF_CAP;
    meta.fn_ptr = (uint64_t)(uintptr_t)fn;
    meta.lib_base = (uint64_t)lib_base;

    int injected = ioctl(-1, FFTR_IOCTL_MAGIC, &meta);
    if (injected >= 0) {
        n = (size_t)injected;
        if (n > FFTR_BUF_CAP) n = FFTR_BUF_CAP;
    }
    buf[n] = '\0';

    int rc = ff_trampoline_invoke(fn, buf, n);
    return rc == 0 ? 0 : 1;
}
