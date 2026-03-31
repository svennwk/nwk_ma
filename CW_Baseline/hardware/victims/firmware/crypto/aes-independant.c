/*
    This file is part of the AESExplorer Example Targets
    Copyright (C) 2012 Colin O'Flynn <coflynn@newae.com>

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "aes-independant.h"
#include "hal.h"

#if HWCRYPTO

void aes_indep_init(void)
{
    HW_AES128_Init();
}

void aes_indep_key(uint8_t * key)
{
    HW_AES128_LoadKey(key);
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
    HW_AES128_Enc_pretrigger(pt);
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
    HW_AES128_Enc_posttrigger(pt);
}

void aes_indep_enc(uint8_t * pt)
{
    HW_AES128_Enc(pt);
}

void aes_indep_mask(uint8_t * m, uint8_t len)
{
}

#elif defined(AVRCRYPTOLIB)
#include "aes128_enc.h"
#include "aes_keyschedule.h"

aes128_ctx_t ctx;

void aes_indep_init(void)
{
	;
}

void aes_indep_key(uint8_t * key)
{
	aes128_init(key, &ctx);
}

void aes_indep_enc(uint8_t * pt)
{
	aes128_enc(pt, &ctx); /* encrypting the data block */
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
    ;
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
    ;
}

void aes_indep_mask(uint8_t * m, uint8_t len)
{
}

#elif defined(SIMPLEAES)

uint8_t enckey[16];

void aes_indep_init(void)
{
	;
}

void aes_indep_key(uint8_t * key)
{
	for(uint8_t i=0; i < 16; i++){
		enckey[i] = key[i];
	}
}

void aes_indep_enc(uint8_t * pt)
{
	uint8_t * result = aes(pt, enckey);
	for(uint8_t i=0; i < 16; i++){
		pt[i] = result[i];
	}
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
    ;
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
    ;
}

void aes_indep_mask(uint8_t * m, uint8_t len)
{
}

#elif defined(DPAV4)

#include "aes.h"
#include "aes_enc.h"

/*  This is the AES RSM 256 encryption function that call the generic AES RSM encryption core*/
void aes256_enc(uint8_t* j, void* buffer, aes256_ctx_t* ctx,uint8_t rng){
	aes_encrypt_core(j,buffer, (aes_genctx_t*)ctx, 14,(uint8_t)rng);
}

aes256_ctx_t ctx;

void aes_indep_init(void)
{
    ;
}

void aes_indep_key(uint8_t * key)
{
	aes256_init(key, &ctx);
}

void aes_indep_enc(uint8_t * pt)
{
	static uint8_t j[0];

	//Encryption with trigger enabled
	aes256_enc(j, pt, &ctx, 1);
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
    ;
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
    ;
}

void aes_indep_mask(uint8_t * m, uint8_t len)
{
}

#elif defined(TINYAES128C)

#include "aes.h"

uint8_t enckey[16];

void send_bin(char* prefix, uint8_t* binarypayload, uint8_t size)
{
    char buffer[128];
    strcpy(buffer, prefix);
    for (int i = 0; i < size; i++) {
         sprintf(buffer + strlen(buffer), "%02X", binarypayload[i]);
    }
    sprintf(buffer + strlen(buffer), "\n");
    simpleserial_put('r', 128, buffer);
}

void aes_indep_init(void)
{
	;
}

void aes_indep_key(uint8_t * key)
{
    AES128_ECB_indp_setkey(key);
}

void aes_indep_enc(uint8_t * pt)
{
    AES128_ECB_indp_crypto(pt);
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
    ;
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
    ;
}

void aes_indep_mask(uint8_t * m, uint8_t len)
{
}

#elif defined(XTSAES)

#include "simpleserial.h"
#include "unistd.h"
#include "aes.h"
#include "aesopt.h"
#include "aestab.h"
#include "brg_endian.h"
#include "brg_types.h"
#include "mode_hdr.h"
#include "xts.h"
#include <stdio.h>

UNIT_TYPEDEF(buf_unit, UNIT_BITS);
BUFR_TYPEDEF(buf_type, UNIT_BITS, AES_BLOCK_SIZE);

xts_encrypt_ctx enc_ctx[1];
xts_decrypt_ctx dec_ctx[1];

int enc_key_len = 32;
int twk_key_len = 16;
uint_8t enc_key[32];
uint_8t twk_key[16];

uint_8t* ptx;
lba_type sec_add;
unsigned int sec_len; 

unsigned int sec_block_len = 16;

buf_type hh, hh2;
uint_8t *pos;
uint_8t *hi;

void send_bin(char* prefix, uint8_t* binarypayload, uint8_t size)
{
    char buffer[128];
    strcpy(buffer, prefix);
    for (int i = 0; i < size; i++) {
         sprintf(buffer + strlen(buffer), "%02X", binarypayload[i]);
    }
    sprintf(buffer + strlen(buffer), "\n");
    simpleserial_put('r', 128, buffer);
}

//Reicht nicht mal annährend
void send_internal_key(char* prefix, uint32_t* payload, uint8_t size)
{
    char buffer[200];
    strcpy(buffer, prefix);
    for (int i = 0; i < size; i++) {
         sprintf(buffer + strlen(buffer), "%04X", payload[i]);
    }
    sprintf(buffer + strlen(buffer), "\n");
    simpleserial_put('r', 200, buffer);
}

void xts_init(void)
{
    ;
}

void xts_enc_key(uint8_t * key)
{
    memcpy(enc_key, key, twk_key_len);
    int enc_ret = xts_encrypt_key(enc_key, enc_key_len, enc_ctx);
    int dec_ret = xts_decrypt_key(enc_key, enc_key_len, dec_ctx);
    //send_internal_key("", enc_ctx->enc_ctx->ks, 44);
    char buffer[32];
    snprintf(buffer, sizeof(buffer), "Enc Key set results: %i %i", enc_ret, dec_ret);
    simpleserial_put('r', 32, buffer);
}

void xts_twk_key(uint8_t * key)
{
    memcpy(enc_key + twk_key_len, key, twk_key_len);
    int enc_ret = xts_encrypt_key(enc_key, enc_key_len, enc_ctx);
    int dec_ret = xts_decrypt_key(enc_key, enc_key_len, dec_ctx);
    //send_internal_key("", enc_ctx->twk_ctx->ks, 44);
    char buffer[32];
    snprintf(buffer, sizeof(buffer), "Twk Key set results: %i %i", enc_ret, dec_ret);
    simpleserial_put('r', 32, buffer);
}

void xts_set_ptx(unsigned char sector[]){
    memcpy(ptx, sector, sec_block_len);	 //Es kommt nur ein Block rein
    char buffer[32];
    int ret = snprintf(buffer, sizeof(buffer), "Sector was Set");
    simpleserial_put('r', 32, buffer);
}

void xts_set_sec_addr(lba_type sector_address){
    sec_add = sector_address;
    uint32_t num1 = (uint32_t)((sector_address & 0xFFFFFFFF00000000LL) >> 32);
    uint32_t num2 = (uint32_t)(sector_address & 0xFFFFFFFFLL);
    char buffer[64];
    snprintf(buffer, sizeof(buffer), "Address set: %X%X", num1, num2);
    simpleserial_put('r', 64, buffer);
}

void xts_set_sec_len(unsigned int sector_len){
    sec_len = sector_len;
    ptx = calloc(sector_len, sizeof(uint8_t));
    char buffer[32];
    snprintf(buffer, sizeof(buffer), "Sector Length: %i", sector_len);
    simpleserial_put('r', 32, buffer);
}

void xts_init_enc()
{
    pos = ptx, hi = ptx + sec_len;

    if( sec_len < AES_BLOCK_SIZE ){
    	char buffer[64];
    	snprintf(buffer, sizeof(buffer), "sec_len < AES_BLOCK_SIZE");
    	simpleserial_put('r', 64, buffer);
        return EXIT_FAILURE;
    }

//Hinweis: Der Block hier drunter ist equivalent zu
//uint64_t sec_addrEnc64 = (uint64_t)UPTR_CAST(hh, 8)[7] | ((uint64_t)UPTR_CAST(hh, 8)[6] << 8) | ((uint64_t)UPTR_CAST(hh, 8)[5] << 16) | ((uint64_t)UPTR_CAST(hh, 8)[4] << 24) 
//		| ((uint64_t)UPTR_CAST(hh, 8)[3] << 32) | ((uint64_t)UPTR_CAST(hh, 8)[2] << 40) | ((uint64_t)UPTR_CAST(hh, 8)[1] << 48) | ((uint64_t)UPTR_CAST(hh, 8)[0] << 56);
// a.k.a. Pointer Cast + Byteswap

#if defined( LONG_LBA )
    *UPTR_CAST(hh, 64) = sec_add;
    memset(UPTR_CAST(hh, 8) + 8, 0, 8);
    uint_64t_to_le(*UPTR_CAST(hh, 64));
#else
    *UPTR_CAST(hh, 32) = sec_add;
    memset(UPTR_CAST(hh, 8) + 4, 0, 12);
    uint_32t_to_le(*UPTR_CAST(hh, 32));
#endif
    
    send_bin("Sector Address B4: ", UPTR_CAST(hh, 8), 16); 
    
    aes_encrypt(UPTR_CAST(hh, 8), UPTR_CAST(hh, 8), enc_ctx->twk_ctx);
    
    send_bin("Sector Address Enc: ", UPTR_CAST(hh, 8), 16); 
}


void xts_enc_round(){
    
    xor_function f_ptr = (!ALIGN_OFFSET(ptx, UNIT_BITS >> 3) ? xor_block_aligned : xor_block );
    
    if(pos + AES_BLOCK_SIZE <= hi)
    {
    	//send_bin("PTX pre XOR: ", pos, 16); 
    
        f_ptr(pos, pos, hh);
        //send_bin("PTX post XOR: ", pos, 16);
        aes_encrypt(pos, pos, enc_ctx->enc_ctx);
        //send_bin("CTX pre XOR: ", pos, 16);
        f_ptr(pos, pos, hh);
        
        //send_bin("CTX post XOR: ", pos, 16); 
        
        memcpy(pos + AES_BLOCK_SIZE, pos, AES_BLOCK_SIZE); //Use current Ciphertext as next Plaintext
        pos += AES_BLOCK_SIZE;
        //send_bin("Tweak b4 MulX: ", UPTR_CAST(hh, 8), 16);
        gf_mulx(hh);
        //send_bin("Tweak after MulX: ", UPTR_CAST(hh, 8), 16);
    }else if(pos < hi)
    {
        uint_8t *tp = pos - AES_BLOCK_SIZE;
        while(pos < hi)
        {
            uint_8t tt = *(pos - AES_BLOCK_SIZE);
            *(pos - AES_BLOCK_SIZE) = *pos;
            *pos++ = tt;
        }
        f_ptr(tp, tp, hh);
        aes_encrypt(tp, tp, enc_ctx->enc_ctx);
        f_ptr(tp, tp, hh);
    }
    return EXIT_SUCCESS;
}

uint8_t* xts_enc_round_gfless(){
    
    uint_8t* pos_in;
    
    xor_function f_ptr = (!ALIGN_OFFSET(ptx, UNIT_BITS >> 3) ? xor_block_aligned : xor_block );
    
    if(pos + AES_BLOCK_SIZE <= hi)
    {
    	//send_bin("PTX pre XOR: ", pos, 16); 
    
        f_ptr(pos, pos, hh);
        //send_bin("PTX post XOR: ", pos, 16);
        aes_encrypt(pos, pos, enc_ctx->enc_ctx);
        //send_bin("CTX pre XOR: ", pos, 16);
        f_ptr(pos, pos, hh);
       
        //send_bin("CTX post XOR: ", pos, 16); 
        
        pos_in = pos;
        
        memcpy(pos + AES_BLOCK_SIZE, pos, AES_BLOCK_SIZE); //Use current Ciphertext as next Plaintext
        pos += AES_BLOCK_SIZE;
    }else if(pos < hi)
    {
        uint_8t *tp = pos - AES_BLOCK_SIZE;
        while(pos < hi)
        {
            uint_8t tt = *(pos - AES_BLOCK_SIZE);
            *(pos - AES_BLOCK_SIZE) = *pos;
            *pos++ = tt;
        }
        f_ptr(tp, tp, hh);
        aes_encrypt(tp, tp, enc_ctx->enc_ctx);
        f_ptr(tp, tp, hh);
    }
    return pos_in;
}

uint8_t* xts_do_gf(){
    //send_bin("Tweak b4 MulX: ", UPTR_CAST(hh, 8), 16);
    gf_mulx(hh);
    //send_bin("Tweak after MulX: ", UPTR_CAST(hh, 8), 16);
    return UPTR_CAST(hh, 8);
}


//Um Tweaks direkt zu testen
void xts_inject_tweak(uint8_t* twk) {
    memcpy(hh, twk, 16);
}

#elif defined(TTABLEAES)
#include "simpleserial.h"

uint32_t enckey[44];

void send_bin(char* prefix, uint8_t* binarypayload, uint8_t size)
{
    char buffer[128];
    strcpy(buffer, prefix);
    for (int i = 0; i < size; i++) {
         sprintf(buffer + strlen(buffer), "%02X", binarypayload[i]);
    }
    sprintf(buffer + strlen(buffer), "\n");
    simpleserial_put('r', 128, buffer);
}

void send_internal_key(char* prefix, uint32_t* payload, uint8_t size)
{
    char buffer[200];
    strcpy(buffer, prefix);
    for (int i = 0; i < size; i++) {
         sprintf(buffer + strlen(buffer), "%04X", payload[i]);
    }
    sprintf(buffer + strlen(buffer), "\n");
    simpleserial_put('r', 200, buffer);
}

void ttable_aes_set_key(uint8_t * key)
{
    opensllAesKeyExpansion32(key, enckey);
    //send_internal_key("", enckey, 16);
}

void ttable_aes_enc(uint8_t * pt)
{
    opensllAesEncrypt(pt, enckey);
}

void ttable_aes_dec(uint8_t * ct)
{
    opensllAesDecrypt(ct, enckey);
}

void twk_mul(uint8_t * input){
    uint8_t Cin, Cout;
    Cin = 0;
    for (int i = 0; i < 16; i++){
        Cout = (input[i] >> 7) & 1;       //MSB, which is shifted out
        input[i] = ((input[i] << 1) + Cin) & 0xFF;  //Actual shift here, with adding the carry from the prev byte
        Cin = Cout;     //Shifted out bit becomes carry for the next byte
    }
    if(Cout == 1){
        input[0] ^= 0x87;//GF_128_FDBK;
    }
}

void twk_mul_balanced(uint8_t * input){
    uint8_t Cin, Cout;
    Cin = 0;
    for (int i = 0; i < 16; i++){
        Cout = (input[i] >> 7) & 1;       //MSB, which is shifted out
        input[i] = ((input[i] << 1) + Cin) & 0xFF;  //Actual shift here, with adding the carry from the prev byte
        Cin = Cout;     //Shifted out bit becomes carry for the next byte
    }
    if(Cout == 1){      //Hardcoded assembly
    	//input[0] ^= 0x87;
        asm("eor %[target], %[source], #0x87"
            :[target] "=r" (input[0])
            :[source] "r" (input[0])
            :);
    }else{
    	//input[0] ^= 0x00;
        asm("eor %[target], %[source], #0x00"
            :[target] "=r" (input[0])
            :[source] "r" (input[0])
            :);
    }

}

void twk_mul_branchless(uint8_t * input){
    uint8_t Cin, Cout;
    //asm("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;");
    //asm("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;");
    //asm("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;");
    //asm("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;");
    uint8_t xor_val = (input[15] >> 7) * 0x87;
    //asm("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;");
    //asm("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;");
    //asm("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;");
    //asm("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;");
    Cin = 0;
    for (int i = 0; i < 16; i++){
        Cout = (input[i] >> 7) & 1;       //MSB, which is shifted out
        input[i] = ((input[i] << 1) + Cin) & 0xFF;  //Actual shift here, with adding the carry from the prev byte
        Cin = Cout;     //Shifted out bit becomes carry for the next byte
    }
    input[0] ^= xor_val;
}

#elif defined(MBEDTLS)
#include "mbedtls/aes.h"

mbedtls_aes_context ctx;

void aes_indep_init(void)
{
	mbedtls_aes_init(&ctx);
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
    ;
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
    ;
}

void aes_indep_key(uint8_t * key)
{
	mbedtls_aes_setkey_enc(&ctx, key, 128);
}

void aes_indep_enc(uint8_t * pt)
{
	mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, pt, pt); /* encrypting the data block */
}

void aes_indep_mask(uint8_t * m, uint8_t len)
{
}

#elif defined(MASKEDAES)

#if defined(ANSSI_AVR)

#include "aesTables.h"
#include "maskedAES128enc.h"

void aes_indep_init(void)
{
}

void aes_indep_key(uint8_t * key)
{
  int i;
  for (i = 0; i < AESKeySize; i++)
    secret[i] = key[i];
}

void aes_indep_enc(uint8_t * pt)
{
  asm_maskedAES128enc();
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
  int i;
  for (i = 0; i < AESInputSize; i++)
    input[i] = pt[i];
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
    int i;
  for (i = 0; i < AESOutputSize; i++)
    pt[i] = input[i];
}

void aes_indep_mask(uint8_t * m, uint8_t len)
{
  int i;
  for (i = 0; i < AESMaskSize; i++)
    mask[i] = m[i];
}

#elif defined(ANSSI_CM4)

#include "platform.h"
#include "string.h"
#include "aes.h"

#ifndef NULL
#define NULL 0
#endif

#define AESKeySize 16
#define AESMaskSize 19
#define AESBlockSize 16

STRUCT_AES aes_ctx;
uint8_t key_mask[AESMaskSize];
uint8_t aes_mask[AESMaskSize];
uint8_t temp_key[AESKeySize];
uint8_t mask_modes;

void aes_indep_init(void)
{
  local_memset(&aes_ctx, 0, sizeof(aes_ctx));
  mask_modes = 0;
}

void aes_indep_key(uint8_t* key)
{
#ifdef TRIG_BEFORE_KS
  int i;
  for (i = 0; i < AESKeySize; i++)
    temp_key[i] = key[i];
#else
  aes(MODE_KEYINIT | mask_modes, &aes_ctx, key,
      NULL /* plaintext */, NULL /* encrypted text */,
      aes_mask, key_mask);
#endif
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
}

void aes_indep_enc(uint8_t* pt)
{
#ifdef TRIG_BEFORE_KS
  aes(MODE_KEYINIT | MODE_AESINIT_ENC | MODE_ENC | mask_modes,
      &aes_ctx, temp_key,
      pt /* plaintext */, pt /* encrypted text */,
      aes_mask, key_mask);
#else
  aes(MODE_AESINIT_ENC | MODE_ENC | mask_modes, &aes_ctx, NULL /* key */,
      pt /* plaintext */, pt /* encryted text */,
      aes_mask, key_mask);
#endif
}

void aes_indep_mask(uint8_t* m, uint8_t len)
{
  int i;
  if (len >= AESMaskSize) {
    for (i = 0; i < AESMaskSize; i++)
      key_mask[i] = m[i];
    mask_modes |= MODE_RANDOM_KEY_EXT;
  } else {
    mask_modes &= ~MODE_RANDOM_KEY_EXT;
  }

  if (len == (2 * AESMaskSize)) {
    for (i = 0; i < AESMaskSize; i++)
      aes_mask[i] = m[i + AESMaskSize];
    mask_modes |= MODE_RANDOM_AES_EXT;
  } else {
    mask_modes &= ~MODE_RANDOM_AES_EXT;
  }
}

#elif defined(RIOUBSAES)

#include "secure_aes_pbs.h"

uint8_t encKey[16];

bitslice_t get_random_bitslice(void)
{
  return get_rand();
}

void aes_indep_init(void)
{
}

void aes_indep_key(uint8_t * key)
{
  for (uint8_t i = 0; i < 16; i++) {
    encKey[i] = key[i];
  }
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
}

void aes_indep_enc(uint8_t * pt)
{
  sec_aes128_enc_packed_bitslice_wrapper(pt, pt, encKey);
}

void aes_indep_mask(uint8_t * m, uint8_t len)
{
}

#elif defined(KNARFRANKBSAES)

#include "masked_combined.h"

uint8_t encKey[16];

int rand(void)
{
  return get_rand();
}

void aes_indep_init(void)
{
}

void aes_indep_key(uint8_t * key)
{
  for (uint8_t i = 0; i < 16; i++) {
    encKey[i] = key[i];
  }
}

void aes_indep_enc_pretrigger(uint8_t * pt)
{
}

void aes_indep_enc_posttrigger(uint8_t * pt)
{
}

void aes_indep_enc(uint8_t * pt)
{
  uint8_t result[16];
  Encrypt(result, pt, encKey);
  for (uint8_t i = 0; i < 16; i++) {
    pt[i] = result[i];
  }
}

void aes_indep_mask(uint8_t * m, uint8_t len)
{
}

#else

#error "Unsupported MASKEDAES implementation"

#endif // MASKEDAES

#else

#error "No Crypto Lib Defined?"

#endif


