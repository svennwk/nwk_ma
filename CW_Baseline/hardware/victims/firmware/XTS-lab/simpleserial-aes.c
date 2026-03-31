/*
    This file is part of the ChipWhisperer Example Targets
    Copyright (C) 2012-2017 NewAE Technology Inc.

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
#include "simpleserial.h"
#include <stdint.h>
#include <stdlib.h>
#include <inttypes.h>

uint8_t set_enc_key(uint8_t* k, uint8_t len)
{
	xts_enc_key(k);
	return 0x00;
}

uint8_t set_twk_key(uint8_t* k, uint8_t len)
{
	xts_twk_key(k);
	return 0x00;
}

uint8_t set_ptx(uint8_t* ptx, uint8_t len)
{
	xts_set_ptx(ptx);
	return 0x00;
}
uint8_t set_sec_addr(uint8_t* sec_addr, uint8_t len)
{
	//send_bin("Sent Sec_Add: ", sec_addr, 8);
	uint64_t sec_addr64 = (uint64_t)sec_addr[7] | ((uint64_t)sec_addr[6] << 8) | ((uint64_t)sec_addr[5] << 16) | ((uint64_t)sec_addr[4] << 24) 
    		| ((uint64_t)sec_addr[3] << 32) | ((uint64_t)sec_addr[2] << 40) | ((uint64_t)sec_addr[1] << 48) | ((uint64_t)sec_addr[0] << 56);
	xts_set_sec_addr(sec_addr64);
	return 0x00;
}
uint8_t set_sec_len(uint8_t* sec_len, uint8_t len)
{
	uint32_t sec_len32 = (uint32_t)sec_len[3] | ((uint32_t)sec_len[2] << 8) | ((uint32_t)sec_len[1] << 16) | ((uint32_t)sec_len[0] << 24);
	xts_set_sec_len(sec_len32);
	return 0x00;
}

uint8_t init_sec_enc(uint8_t* i, uint8_t len)
{
	trigger_high();
	xts_init_enc();
        trigger_low();
        simpleserial_put('r', 32, "Init Finished");
	return 0x00;
}

uint8_t enc_round(uint8_t* i, uint8_t len)
{
	trigger_high();
	xts_enc_round();
        trigger_low();
        simpleserial_put('r', 32, "Round Finished");
	return 0x00;
}

uint8_t enc_round_gfless(uint8_t* i, uint8_t len)
{
	trigger_high();
	uint8_t* ctx = xts_enc_round_gfless();
        trigger_low();
        //simpleserial_put('r', 32, "Sector part encrypted");
        send_bin("", ctx, 16);
	return 0x00;
}

uint8_t do_gf(uint8_t* i, uint8_t len)
{
	trigger_high();
	uint8_t* gf_ret = xts_do_gf();
        trigger_low();
        //send_bin("Tweak after MulX: ", gf_ret, 16);
        simpleserial_put('r', 32, "GF Multiplication performed");
	return 0x00;
}

uint8_t inject_tweak(uint8_t* twk, uint8_t len){
	xts_inject_tweak(twk);
	simpleserial_put('r', 32, "Tweak Injected");
	return 0x00;
}

uint8_t get_pt(uint8_t* pt, uint8_t len)
{
    aes_indep_enc_pretrigger(pt);

	trigger_high();

  #ifdef ADD_JITTER
  for (volatile uint8_t k = 0; k < (*pt & 0x0F); k++);
  #endif

	aes_indep_enc(pt); /* encrypting the data block */

    aes_indep_enc_posttrigger(pt);

	simpleserial_put('r', 16, pt);
	trigger_low();
	return 0x00;
}

uint8_t reset(uint8_t* x, uint8_t len)
{
    // Reset key here if needed
	return 0x00;
}

static uint16_t num_encryption_rounds = 10;

uint8_t enc_multi_getpt(uint8_t* pt, uint8_t len)
{
    aes_indep_enc_pretrigger(pt);

    for(unsigned int i = 0; i < num_encryption_rounds; i++){
        trigger_high();
        aes_indep_enc(pt);
        trigger_low();
    }

    aes_indep_enc_posttrigger(pt);
	simpleserial_put('r', 16, pt);
    return 0;
}

uint8_t enc_multi_setnum(uint8_t* t, uint8_t len)
{
    //Assumes user entered a number like [0, 200] to mean "200"
    //which is most sane looking for humans I think
    num_encryption_rounds = t[1];
    num_encryption_rounds |= t[0] << 8;
    return 0;
}

#if SS_VER == SS_VER_2_1
uint8_t aes(uint8_t cmd, uint8_t scmd, uint8_t len, uint8_t *buf)
{
    uint8_t req_len = 0;
    uint8_t err = 0;
    uint8_t mask_len = 0;
    if (scmd & 0x04) {
        // Mask has variable length. First byte encodes the length
        mask_len = buf[req_len];
        req_len += 1 + mask_len;
        if (req_len > len) {
            return SS_ERR_LEN;
        }
        err = get_mask(buf + req_len - mask_len, mask_len);
        if (err)
            return err;
    }

    if (scmd & 0x02) {
        req_len += 16;
        if (req_len > len) {
            return SS_ERR_LEN;
        }
        err = get_key(buf + req_len - 16, 16);
        if (err)
            return err;
    }
    if (scmd & 0x01) {
        req_len += 16;
        if (req_len > len) {
            return SS_ERR_LEN;
        }
        err = get_pt(buf + req_len - 16, 16);
        if (err)
            return err;
    }

    if (len != req_len) {
        return SS_ERR_LEN;
    }

    return 0x00;

}
#endif

int main(void)
{
    uint8_t tmp[KEY_LENGTH] = {DEFAULT_KEY};

    platform_init();
    init_uart();
    trigger_setup();

    xts_init();

    /* Uncomment this to get a HELLO message for debug */

     //putch('h');
     //putch('e');
     //putch('l');
     //putch('l');
     //putch('o');
     //putch('\n');

    simpleserial_init();
    simpleserial_addcmd('k', 16, set_enc_key);	//set encryption key
    simpleserial_addcmd('t', 16, set_twk_key);	//set tweak key
    simpleserial_addcmd('p', 16, set_ptx);		//set plaintext
    simpleserial_addcmd('a', 8, set_sec_addr);	//set sector address
    simpleserial_addcmd('l', 4, set_sec_len);		//set sector length
    simpleserial_addcmd('i', 0, init_sec_enc);	//initialize encryption/decryption (?) 
    simpleserial_addcmd('e', 0, enc_round);		//perform one sector part encryption iteration
    simpleserial_addcmd('c', 0, enc_round_gfless);	//perform one sector part encryption iteration without gf multiplication
    simpleserial_addcmd('g', 0, do_gf);		//perform gf multiplication
    //Debug Commands
    simpleserial_addcmd('u', 16, inject_tweak);	//u for underhanded tactics
    
    while(1)
        simpleserial_get();
}
