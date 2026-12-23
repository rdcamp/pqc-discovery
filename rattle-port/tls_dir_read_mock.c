#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fake_errno;
static int calls;
static unsigned char record[1048];
static const char *mode(void) { const char *s = getenv("PQC_READDIR_CASE"); return s ? s : "ok"; }
static int is(const char *s) { return strcmp(mode(), s) == 0; }
static void log_event(const char *s) {
    const char *path = getenv("PQC_READDIR_LOG");
    if (!path) return;
    FILE *f = fopen(path, "a");
    if (f) { fprintf(f, "%s\n", s); fclose(f); }
}
int mock_open(const unsigned char *path, int flags) {
    (void)path; (void)flags; log_event("open");
    return is("open") ? -1 : 73;
}
int mock_close(int fd) { (void)fd; log_event("close"); return 0; }
void *mock_fdopendir(int fd) {
    (void)fd; log_event("fdopendir");
    return is("fdopendir") ? NULL : record;
}
int *mock_error(void) { return is("null_errno") ? NULL : &fake_errno; }
const unsigned char *mock_readdir(void *dir) {
    (void)dir; log_event("readdir");
    if (is("eio")) { fake_errno = 5; return NULL; }
    if (calls++) return NULL;
    memset(record, 0, sizeof(record));
    record[16] = is("bad_len") ? 10 : 24;
    record[18] = 2;
    record[21] = 'a';
    record[22] = is("embedded_nul") ? 0 : 'b';
    record[23] = is("no_nul") ? 'x' : 0;
    return record;
}
int mock_closedir(void *dir) { (void)dir; log_event("closedir"); return 0; }
#include <fcntl.h>
#include <unistd.h>
int mock_dirfd(void *dir) { (void)dir; log_event("dirfd"); return is("dirfd") ? -1 : 73; }
int mock_openat(int fd, const char *name, int flags) {
    log_event("openat");
    if (fd != 73 || strcmp(name, "ab") != 0 || flags != 0x1000104 || is("child")) return -1;
    int child = open(getenv("PQC_DIR_CHILD"), (is("read_error") ? O_WRONLY : O_RDONLY) | O_NONBLOCK);
    const char *path = getenv("PQC_DIR_FD");
    FILE *f = path ? fopen(path, "w") : NULL;
    if (f) { fprintf(f, "%d", child); fclose(f); }
    return child;
}
int mock_sysctlbyname(const char *key, void *old, size_t *len, const void *newp, size_t newlen) {
    if (old == NULL || len == NULL || newp != NULL || newlen) return -1;
    if (strcmp(key, "kern.ostype") == 0) {
        log_event("ostype");
        if (is("os_error")) return -1;
        const char *v = is("wrong_os") ? "Linux" : "Darwin";
        size_t n = strlen(v) + 1; if (*len < n) return -1;
        memcpy(old, v, n); *len = is("bad_os_len") ? 65 : n; return 0;
    }
    if (strcmp(key, "hw.machine") == 0) {
        log_event("machine");
        if (is("machine_error")) return -1;
        const char *v = is("wrong_machine") ? "x86_64" : "arm64";
        size_t n = strlen(v) + 1; if (*len < n) return -1;
        memcpy(old, v, n); *len = is("bad_machine_len") ? 65 : n; return 0;
    }
    if (strcmp(key, "sysctl.proc_translated") == 0) {
        log_event("translated");
        if (is("proc_error") || *len < sizeof(int)) return -1;
        int v = is("translated") ? 1 : 0;
        memcpy(old, &v, sizeof(v)); *len = is("bad_proc_len") ? 3 : sizeof(v); return 0;
    }
    return -1;
}
