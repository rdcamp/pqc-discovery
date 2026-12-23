#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>
#include <stdio.h>
static int select_setting(SecCertificateRef cert, char *out, size_t cap) {
  CFArrayRef settings = NULL;
  OSStatus status = SecTrustSettingsCopyTrustSettings(cert, kSecTrustSettingsDomainSystem, &settings);
  if (status != errSecSuccess) { if (settings) CFRelease(settings); snprintf(out, cap, "e%d", (int)status); return 1; }
  if (!settings || CFGetTypeID(settings) != CFArrayGetTypeID()) { if (settings) CFRelease(settings); return 0; }
  CFIndex n = CFArrayGetCount(settings);
  if (n < 0 || n > 10000) { CFRelease(settings); return 0; }
  int64_t chosen = 0;
  for (CFIndex i = 0; i < n; i++) {
    CFTypeRef item = CFArrayGetValueAtIndex(settings, i);
    if (!item || CFGetTypeID(item) != CFDictionaryGetTypeID()) { CFRelease(settings); return 0; }
    CFDictionaryRef dict = (CFDictionaryRef)item;
    CFTypeRef policy = CFDictionaryGetValue(dict, CFSTR("kSecTrustSettingsPolicyName"));
    if (policy) { if (CFGetTypeID(policy) != CFStringGetTypeID()) { CFRelease(settings); return 0; } if (!CFEqual(policy, CFSTR("sslServer"))) continue; }
    CFTypeRef number = CFDictionaryGetValue(dict, CFSTR("kSecTrustSettingsResult"));
    int64_t value = 1;
    if (number && (CFGetTypeID(number) != CFNumberGetTypeID() || !CFNumberGetValue((CFNumberRef)number, kCFNumberSInt64Type, &value))) { CFRelease(settings); return 0; }
    if (value == 1 || value == 2 || value == 3) { chosen = value; break; }
  }
  CFRelease(settings);
  snprintf(out, cap, "v%lld", (long long)chosen);
  return 1;
}
int main(void) {
  CFArrayRef certs = NULL;
  OSStatus status = SecTrustSettingsCopyCertificates(kSecTrustSettingsDomainSystem, &certs);
  if (status != errSecSuccess || !certs) { if (certs) CFRelease(certs); return 1; }
  CFIndex n = CFArrayGetCount(certs), total = 0;
  if (n < 0 || n > 10000) { CFRelease(certs); return 1; }
  const char *digits = "0123456789abcdef";
  for (CFIndex i = 0; i < n; i++) {
    SecCertificateRef cert = (SecCertificateRef)CFArrayGetValueAtIndex(certs, i);
    if (!cert) { CFRelease(certs); return 1; }
    CFDataRef data = SecCertificateCopyData(cert);
    if (!data) { CFRelease(certs); return 1; }
    CFIndex len = CFDataGetLength(data); const UInt8 *bytes = CFDataGetBytePtr(data);
    if (len <= 0 || len > 1048576 || !bytes || (total += len) > 16777216) { CFRelease(data); CFRelease(certs); return 1; }
    char selection[48];
    if (!select_setting(cert, selection, sizeof(selection))) { CFRelease(data); CFRelease(certs); return 1; }
    for (CFIndex j = 0; j < len; j++) { putchar(digits[bytes[j] >> 4]); putchar(digits[bytes[j] & 15]); }
    printf("\t%s\n", selection);
    CFRelease(data);
  }
  CFRelease(certs);
  return ferror(stdout) ? 1 : 0;
}
