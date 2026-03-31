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
	ttable_aes_set_key(k);
    	simpleserial_put('r', 32, "Enc Key set\n");
	return 0x00;
}

uint8_t enc_ptx(uint8_t* i, uint8_t len)
{
	uint8_t ptx[16];
	for(int j = 0; j < 16; j++){
		ptx[j] = rand() % 256;
	}
	//send_bin("", ptx, 16);
	trigger_high();
	ttable_aes_enc(ptx);
	trigger_low();
	//send_bin("", ptx, 16);
	return 0x00;
}

uint8_t enc_fixed_ptx(uint8_t* ptx, uint8_t len)
{
	//send_bin("", ptx, 16);
	trigger_high();
	
	//for(int i = 0; i < 100; i++){
	//    asm("nop");
	//}
	
	ttable_aes_enc(ptx);
	
	//for(int i = 0; i < 100; i++){
	//    asm("nop");
	//}
	
	trigger_low();
	//send_bin("", ptx, 16);
	return 0x00;
}

uint8_t do_gf(uint8_t* input, uint8_t len)
{
	trigger_high();
	twk_mul(input);
        trigger_low();
        simpleserial_put('r', 32, "GF Multiplication performed");
	return 0x00;
}

uint8_t do_gf_balanced(uint8_t* input, uint8_t len)
{
	trigger_high();
	twk_mul_balanced(input);
        trigger_low();
        simpleserial_put('r', 32, "GF Multiplication performed");
	return 0x00;
}

uint8_t do_gf_branchless(uint8_t* input, uint8_t len)
{
	trigger_high();
	twk_mul_branchless(input);
        trigger_low();
        simpleserial_put('r', 32, "GF Multiplication performed");
	return 0x00;
}

int main(void)
{
    uint8_t tmp[KEY_LENGTH] = {DEFAULT_KEY};

    platform_init();
    init_uart();
    trigger_setup();

    simpleserial_init();
    simpleserial_addcmd('k', 16, set_enc_key);	//set encryption key
    simpleserial_addcmd('e', 0, enc_ptx);	//encrypt random plaintext
    simpleserial_addcmd('c', 16, enc_fixed_ptx);	//encrypt fixed plaintext
    simpleserial_addcmd('x', 16, do_gf);	//perform branched GF-Mul on input
    simpleserial_addcmd('d', 16, do_gf_balanced);	//perform balanced GF-Mul on input
    simpleserial_addcmd('z', 16, do_gf_branchless);	//perform branchless GF-Mul on input
    
    while(1)
        simpleserial_get();
}
