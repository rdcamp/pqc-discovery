#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static int mode(const char *s) { const char *m = getenv("MODE"); return m && strcmp(m, s) == 0; }
static CFNumberRef num(int64_t v) { return CFNumberCreate(NULL, kCFNumberSInt64Type, &v); }
static void add(CFMutableArrayRef a, CFTypeRef policy, CFTypeRef result) {
  CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  if (policy) CFDictionarySetValue(d, CFSTR("kSecTrustSettingsPolicyName"), policy);
  if (result) CFDictionarySetValue(d, CFSTR("kSecTrustSettingsResult"), result);
  CFArrayAppendValue(a, d); CFRelease(d);
}
int32_t SecTrustSettingsCopyCertificates(uint32_t domain, CFArrayRef *out) {
  if (domain != 2) abort(); const void *item = CFSTR("fake-cert");
  *out = CFArrayCreate(NULL, &item, 1, &kCFTypeArrayCallBacks); return *out ? 0 : -1;
}
CFDataRef SecCertificateCopyData(CFTypeRef cert) {
  if (!CFEqual(cert, CFSTR("fake-cert"))) abort(); const UInt8 bytes[] = {1,2,3}; return CFDataCreate(NULL, bytes, 3);
}
int32_t SecTrustSettingsCopyTrustSettings(CFTypeRef cert, uint32_t domain, CFArrayRef *out) {
  if (domain != 2 || !CFEqual(cert, CFSTR("fake-cert"))) abort();
  if (mode("nullarray")) { *out = NULL; return 0; }
  if (mode("badarray")) { *out = (CFArrayRef)CFRetain(CFSTR("not an array")); return 0; }
  CFMutableArrayRef a = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
  if (!a) return -1;
  if (mode("status")) { *out = a; return -42; }
  if (mode("default")) add(a, NULL, NULL);
  if (mode("ssl3")) { CFNumberRef n = num(3); add(a, CFSTR("sslServer"), n); CFRelease(n); }
  if (mode("nonssl")) { CFNumberRef n = num(3); add(a, CFSTR("sslClient"), n); CFRelease(n); }
  if (mode("invalid")) { CFNumberRef n = num(4); add(a, NULL, n); CFRelease(n); }
  if (mode("ordering")) { CFNumberRef zero = num(0), two = num(2), three = num(3); add(a, NULL, zero); add(a, CFSTR("sslClient"), three); add(a, CFSTR("sslServer"), two); add(a, NULL, three); CFRelease(zero); CFRelease(two); CFRelease(three); }
  if (mode("wrongitem")) CFArrayAppendValue(a, CFSTR("not a dictionary"));
  if (mode("wrongpolicy")) { CFNumberRef n = num(1); add(a, n, NULL); CFRelease(n); }
  if (mode("wrongresult")) add(a, NULL, CFSTR("not a number"));
  *out = a; return 0;
}
