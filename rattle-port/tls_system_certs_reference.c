// Independent read-only system-domain DER enumeration reference.
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
int main(void) {
    CFArrayRef array = NULL;
    OSStatus status = SecTrustSettingsCopyCertificates(kSecTrustSettingsDomainSystem, &array);
    if (status == errSecSuccess && array) {} else return 1;
    CFIndex count = CFArrayGetCount(array), total = 0;
    if (count < 0 || count > 10000) { CFRelease(array); return 1; }
    const char *digits = "0123456789abcdef";
    for (CFIndex i = 0; i < count; i++) {
        SecCertificateRef cert = (SecCertificateRef)CFArrayGetValueAtIndex(array, i);
        if (cert == NULL) { CFRelease(array); return 1; }
        CFDataRef data = SecCertificateCopyData(cert);
        if (data == NULL) { CFRelease(array); return 1; }
        CFIndex size = CFDataGetLength(data);
        const UInt8 *bytes = CFDataGetBytePtr(data);
        if (size <= 0 || size > 1048576 || bytes == NULL) { CFRelease(data); CFRelease(array); return 1; }
        total += size;
        if (total > 16777216) { CFRelease(data); CFRelease(array); return 1; }
        for (CFIndex j = 0; j < size; j++) { putchar(digits[bytes[j] >> 4]); putchar(digits[bytes[j] & 15]); }
        putchar('\n');
        CFRelease(data);
    }
    CFRelease(array);
    return ferror(stdout) ? 1 : 0;
}
