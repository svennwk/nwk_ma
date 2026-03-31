#include <inttypes.h>

void opensllAesEncrypt(unsigned char *in, const uint32_t *key);
void opensllAesDecrypt(unsigned char *in, const uint32_t *key);
void opensllAesKeyExpansion32(uint8_t* userKey, void* key);
