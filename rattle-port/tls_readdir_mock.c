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
