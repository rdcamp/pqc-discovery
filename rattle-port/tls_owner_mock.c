/* Local test double for the five allocation symbols used by tls_owner_mac.rt.
   It does not implement TLS and must never be used outside the test. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int method, context, session;
static void event(char c) {
    const char *path = getenv("PQC_OWNER_LOG");
    if (!path) return;
    FILE *f = fopen(path, "a");
    if (f) { fputc(c, f); fclose(f); }
}
static int fail(const char *name) {
    const char *value = getenv("PQC_OWNER_FAIL");
    return value && strcmp(value, name) == 0;
}
void *TLS_client_method(void) { event('M'); return fail("method") ? NULL : &method; }
void *SSL_CTX_new(void *m) { event('C'); return m && !fail("ctx") ? &context : NULL; }
void SSL_CTX_free(void *p) { if (p == &context) event('c'); else event('!'); }
void *SSL_new(void *c) { static int calls; event('S'); if (fail("ssl_once") && calls++ == 0) return NULL; return c == &context && !fail("ssl") ? &session : NULL; }
void SSL_free(void *p) { if (p == &session) event('s'); else event('!'); }
__attribute__((destructor)) static void unloaded(void) { event('D'); }
