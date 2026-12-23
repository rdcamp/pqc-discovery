#include "tls_dir_read_mock.c"
int mock_single_open(const unsigned char *path, int flags) {
    (void)path;
    log_event("single_open");
    if (flags != 0x21000004 || is("single_open_error")) return -1;
    int fd = open(getenv("PQC_DIR_CHILD"), is("read_error") ? O_WRONLY : O_RDONLY);
    const char *name = getenv("PQC_DIR_FD");
    FILE *out = name ? fopen(name, "w") : NULL;
    if (out) { fprintf(out, "%d", fd); fclose(out); }
    return fd;
}
