#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static char array_token, certs[2], data_tokens[2];
static const unsigned char bytes[2][3] = {{1,2,3}, {4,5,6}};
static int mode(const char *s) { const char *m = getenv("MODE"); return m && strcmp(m, s) == 0; }
static void log_event(const char *s) { const char *p = getenv("EVENT_LOG"); if (!p) abort(); FILE *f = fopen(p, "a"); if (!f) abort(); fprintf(f, "%s\n", s); fclose(f); }
void CFRelease(void *p) { if (p == &array_token) log_event("array"); else if (p == &data_tokens[0]) log_event("data0"); else if (p == &data_tokens[1]) log_event("data1"); else abort(); }
int32_t SecTrustSettingsCopyCertificates(uint32_t domain, void **out) { if (domain != 2) abort(); *out = mode("nullarray") ? NULL : &array_token; return mode("status") ? -1 : 0; }
int64_t CFArrayGetCount(void *p) { if (p != &array_token) abort(); if (mode("badcount")) return -1; if (mode("bigcount")) return 10001; return 2; }
void *CFArrayGetValueAtIndex(void *p, int64_t i) { if (p != &array_token || i < 0 || i > 1) abort(); if (mode("nullcert") && i == 1) return NULL; return &certs[i]; }
void *SecCertificateCopyData(void *p) { if (p != &certs[0] && p != &certs[1]) abort(); int i = p == &certs[1]; if (mode("nulldata") && i == 1) return NULL; return &data_tokens[i]; }
int64_t CFDataGetLength(void *p) { if (p != &data_tokens[0] && p != &data_tokens[1]) abort(); if (p == &data_tokens[1] && mode("badlen")) return 0; if (p == &data_tokens[1] && mode("biglen")) return 1048577; return 3; }
const unsigned char *CFDataGetBytePtr(void *p) { if (p != &data_tokens[0] && p != &data_tokens[1]) abort(); int i = p == &data_tokens[1]; if (i && mode("nullbytes")) return NULL; return bytes[i]; }
