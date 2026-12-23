// Test double only; no TLS or actual certificate parsing.
#include "tls_owner_mock.c"
static int store, cert, parses;
#ifndef NO_GET_STORE
void *SSL_CTX_get_cert_store(void *ctx) { event('T'); if (ctx != &context) event('!'); return fail("store") ? NULL : &store; }
#endif
#ifndef NO_PARSE
void *d2i_X509(void **out, const unsigned char **cursor, long len) {
    event('P'); parses++;
    if (out != NULL || cursor == NULL || len <= 0) { event('!'); return NULL; }
    if (fail("parse") || (fail("parse_second") && parses == 2)) return NULL;
    *cursor += fail("trailing") ? len - 1 : len;
    return &cert;
}
#endif
#ifndef NO_ADD
int X509_STORE_add_cert(void *s, void *c) { event('A'); if (s != &store || c != &cert) event('!'); return fail("add") ? 0 : 1; }
#endif
#ifndef NO_FREE
void X509_free(void *c) { event(c == &cert ? 'F' : '!'); }
#endif
