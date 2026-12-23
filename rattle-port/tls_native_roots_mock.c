#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static int mode(const char *s) { const char *m = getenv("MODE"); return m && strcmp(m, s) == 0; }
int32_t SecTrustSettingsCopyCertificates(uint32_t domain, CFArrayRef *out) {
    if (domain > 2) abort();
    if (mode("null") && domain == 0) { *out = NULL; return 0; }
    if (mode("enum_badtype") && domain == 0) { *out = (CFArrayRef)CFRetain(CFSTR("bad")); return 0; }
    CFMutableArrayRef a = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    const char *ids = mode("empty") ? "" : (domain == 0 ? "abe" : (domain == 1 ? "acf" : "abcdeg"));
    for (const char *p = ids; *p; ++p) {
        CFStringRef x = CFStringCreateWithBytes(NULL, (const UInt8 *)p, 1, kCFStringEncodingASCII, false);
        CFArrayAppendValue(a, x); CFRelease(x);
    }
    *out = a;
    if (mode("no_trust") && domain == 0) return -25263;
    if (mode("enum_error") && domain == 0) return -42;
    return 0;
}
CFDataRef SecCertificateCopyData(CFTypeRef cert) {
    UInt8 c = (UInt8)CFStringGetCharacterAtIndex((CFStringRef)cert, 0);
    return CFDataCreate(NULL, &c, 1);
}
int32_t SecTrustSettingsCopyTrustSettings(CFTypeRef cert, uint32_t domain, CFArrayRef *out) {
    if (domain > 2) abort();
    char c = (char)CFStringGetCharacterAtIndex((CFStringRef)cert, 0);
    if (mode("wrongtype") && domain == 0 && c == 'a') { *out = (CFArrayRef)CFRetain(CFSTR("bad")); return 0; }
    CFMutableArrayRef a = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    *out = a;
    if (domain == 0 && c == 'e') return -42;
    int32_t result = 0;
    if ((domain == 0 && c == 'a') || (domain == 1 && c == 'c') || (domain == 2 && (c == 'b' || c == 'g'))) result = 3;
    if (domain == 0 && c == 'b') result = 2;
    if (domain == 1 && (c == 'a' || c == 'f')) result = 1;
    if (result != 0) {
        CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFNumberRef n = CFNumberCreate(NULL, kCFNumberSInt32Type, &result);
        CFDictionarySetValue(d, CFSTR("kSecTrustSettingsResult"), n);
        CFArrayAppendValue(a, d); CFRelease(n); CFRelease(d);
    }
    return 0;
}
