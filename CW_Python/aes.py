#%%
from copy import copy

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

#region AES Functions

#region AES Subfunctions

sbox =  [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67,
        0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59,
        0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7,
        0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1,
        0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05,
        0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83,
        0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29,
        0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
        0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa,
        0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c,
        0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc,
        0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
        0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19,
        0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee,
        0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
        0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4,
        0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6,
        0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
        0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9,
        0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e,
        0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1,
        0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0,
        0x54, 0xbb, 0x16]

def addRoundKey(state, roundKey):
    for i in range(len(roundKey)):
        state[i] ^= roundKey[i]

def subBytes(state):
    for i in range(len(state)):
        state[i] = sbox[state[i]]

def shiftRows(state):
    for i in range(len(state)):
        row = state[i:i+16:4]
        state[i:i+16:4] = row[i:] + row[:i]



def galois_multiplication(a, b):
        """Galois multiplication of 8 bit characters a and b."""
        p = 0
        for counter in range(8):
            if b & 1: p ^= a
            hi_bit_set = a & 0x80
            a <<= 1
            # keep a 8 bit
            a &= 0xFF
            if hi_bit_set:
                a ^= 0x1b
            b >>= 1
        return p        

def mixColumns(state, isInv):
    # iterate over the 4 columns
    for i in range(4):
        # construct one column by slicing over the 4 rows
        column = state[i*4:i*4+4]
        # apply the mixColumn on one column
        column = mixColumn(column, isInv)
        # put the values back into the state
        state[i*4:i*4+4] = column

    return state

# galois multiplication of 1 column of the 4x4 matrix
def mixColumn(column, isInv):
    if isInv: mult = [14, 9, 13, 11]
    else: mult = [2, 1, 1, 3]
    cpy = list(column)
    g = galois_multiplication

    column[0] = g(cpy[0], mult[0]) ^ g(cpy[3], mult[1]) ^ \
                g(cpy[2], mult[2]) ^ g(cpy[1], mult[3])
    column[1] = g(cpy[1], mult[0]) ^ g(cpy[0], mult[1]) ^ \
                g(cpy[3], mult[2]) ^ g(cpy[2], mult[3])
    column[2] = g(cpy[2], mult[0]) ^ g(cpy[1], mult[1]) ^ \
                g(cpy[0], mult[2]) ^ g(cpy[3], mult[3])
    column[3] = g(cpy[3], mult[0]) ^ g(cpy[2], mult[1]) ^ \
                g(cpy[1], mult[2]) ^ g(cpy[0], mult[3])
    return column

#endregion

#region Key Expansion

def rotate(word):
        return word[1:] + word[:1]

# Rijndael Rcon
Rcon = [0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
        0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97,
        0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72,
        0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66,
        0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04,
        0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d,
        0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3,
        0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61,
        0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a,
        0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
        0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc,
        0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5,
        0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a,
        0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d,
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c,
        0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35,
        0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4,
        0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc,
        0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08,
        0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a,
        0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d,
        0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2,
        0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 0x74,
        0xe8, 0xcb ]

def getRconValue(num):
    """Retrieves a given Rcon Value"""
    return Rcon[num]

def core(word, iteration):
    """Key schedule core."""
    # rotate the 32-bit word 8 bits to the left
    word = rotate(word)
    # apply S-Box substitution on all 4 parts of the 32-bit word
    for i in range(4):
        word[i] = sbox[word[i]]
    # XOR the output of the rcon operation with i to the first part
    # (leftmost) only
    word[0] = word[0] ^ getRconValue(iteration)
    return word

def expandKey(key):
    size = 16
    expandedKeySize = 176  
    """Rijndael's key expansion.

    Expands an 128,192,256 key into an 176,208,240 bytes key

    expandedKey is a char list of large enough size,
    key is the non-expanded key.
    """
    # current expanded keySize, in bytes
    currentSize = 0
    rconIteration = 1
    expandedKey = [0] * expandedKeySize

    # set the 16, 24, 32 bytes of the expanded key to the input key
    for j in range(size):
        expandedKey[j] = key[j]
    currentSize += size

    while currentSize < expandedKeySize:
        # assign the previous 4 bytes to the temporary value t
        t = expandedKey[currentSize-4:currentSize]

        # every 16,24,32 bytes we apply the core schedule to t
        # and increment rconIteration afterwards
        if currentSize % size == 0:
            t = core(t, rconIteration)
            rconIteration += 1

        # We XOR t with the four-byte block 16,24,32 bytes before the new
        # expanded key.  This becomes the next four bytes in the expanded
        # key.
        for m in range(4):
            expandedKey[currentSize] = expandedKey[currentSize - size] ^ \
                    t[m]
            currentSize += 1

    return expandedKey
#endregion

#endregion

#region Relevant Functions

def generateSBoxIntermediateValues(ptx, key, ctx=None):
    result = []
    expandedKey = expandKey(key)
    state = copy(ptx)
    addRoundKey(state, expandedKey[0:16])
    for i in range(1, 10):
        subBytes(state)
        result.append(copy(state))
        shiftRows(state)
        mixColumns(state, False)
        addRoundKey(state, expandedKey[16*i:16*i+16])
    subBytes(state)
    result.append(copy(state))
    shiftRows(state)
    addRoundKey(state, expandedKey[160:176])

    if(ctx != None):
        assert(state == ctx)

    return result

def cipher(ptx, key):
    expandedKey = expandKey(key)
    state = copy(ptx)
    addRoundKey(state, expandedKey[0:16])
    for i in range(1, 10):
        subBytes(state)
        shiftRows(state)
        mixColumns(state, False)
        addRoundKey(state, expandedKey[16*i:16*i+16])
    subBytes(state)
    shiftRows(state)
    addRoundKey(state, expandedKey[160:176])

    return state

#endregion

'''
# %%      
key = ["0f", "15", "71", "c9", "47", "d9", "e8", "59", "0c", "b7", "ad", "d6", "af", "7f", "67", "98"]

#expand key
key = bytearray.fromhex("".join(key))
w = expandKey(key)

print("".join(w))   #Zertifiziert Funktioniert
# %%
#AES Test
key = bytearray.fromhex("4271CFFB9D2F873747B06A338D38F44D")
ptx = bytearray.fromhex("f4408d2f4677f362301becd001b2cd40")

backend = default_backend()
algo = algorithms.AES(key)
cipher = Cipher(algorithm=algo, mode=modes.ECB(), backend=backend)
encryptor = cipher.encryptor()
decryptor = cipher.decryptor()
ct = encryptor.update(ptx)
print("TARGET CTX: " + ct.hex(), end="\n\n")

#ptx = bytearray.fromhex("ffeeddccbbaa99887766554433221100")

#Execute AES with partial functions
expandedKey = expandKey(key)
state = ptx

#print("Start State: " + state.hex())
addRoundKey(state, expandedKey[0:16])
for i in range(1, 10):
    print("Input to Round " + str(i) + " : " + state.hex())
    subBytes(state)
    print("After S-Box: " + state.hex())
    shiftRows(state)
    print("After ShiftRows: " + state.hex())
    mixColumns(state, False)
    print("After MixColumns: " + state.hex())
    addRoundKey(state, expandedKey[16*i:16*i+16])
    print("Used Round Key: " + "".join([hex(byte)[2:].zfill(2) for byte in expandedKey[16*i:16*i+16]]))
    print("")
subBytes(state)
shiftRows(state)
addRoundKey(state, expandedKey[160:176])
print(state.hex())

#%% 
# Large Test

from random import randbytes

def testEnc(ptx, key):
    expandedKey = expandKey(key)
    state = ptx
    addRoundKey(state, expandedKey[0:16])
    for i in range(1, 10):
        subBytes(state)
        shiftRows(state)
        mixColumns(state, False)
        addRoundKey(state, expandedKey[16*i:16*i+16])
    subBytes(state)
    shiftRows(state)
    addRoundKey(state, expandedKey[160:176])

#Test Run
ptxs = []
keys = []
for i in range(1000):
    ptxs.append(bytearray(randbytes(16)))
for i in range(50):
    keys.append(bytearray(randbytes(16)))

backend = default_backend()

for key in keys:
    algo = algorithms.AES(key)
    cipher = Cipher(algorithm=algo, mode=modes.ECB(), backend=backend)
    encryptor = cipher.encryptor()

    for ptx in ptxs:
        ct = encryptor.update(ptx)
        testEnc(ptx,key)
        assert(ptx == ct)



# %%
'''