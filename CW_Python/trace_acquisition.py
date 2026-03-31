#%% Base Setup, always run before anything else
import csv
import os
import chipwhisperer as cw
import time
import numpy as np
import itertools
import collections
from scipy.ndimage import shift
import scipy.stats as stats
import chipwhisperer.common.utils.aes_cipher
from chipwhisperer.analyzer import aes_funcs
from statistics import mode
from scipy import signal
import aes
from copy import copy
import h5py
import psutil
import gc

import matplotlib
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.widgets import Widget

#%matplotlib widget

SCOPETYPE = 'OPENADC'
PLATFORM = 'CW308_STM32F3'
CRYPTO_TARGET='TINYAES128C'
SS_VER='SS_VER_1_1'

def correlate(trace, template_candidate, idx_list):
    correlation = np.array([np.abs(stats.pearsonr(template_candidate, trace[idx:idx+len(template_candidate)])[0]) for idx in idx_list])
    return correlation

def h5_tree(val, pre='', attr=True):

    def printAttrs(attr, pre=''):
        if(attr):
            for k, v in val.attrs.items():
                print(pre + "|++ " + str(k) + " : " + str(v))

    items = len(val)
    for key, val in val.items():
        items -= 1
        if items == 0:
            # the last item
            if type(val) == h5py._hl.group.Group:
                print(pre + '>>> ' + key)
                printAttrs(attr, pre+'    ')
                h5_tree(val, pre+'    ', attr)
            else:
                print(pre + '>>> ' + key + ' (%d)' % len(val))
                printAttrs(attr, pre)
        else:
            if type(val) == h5py._hl.group.Group:
                print(pre + '|>> ' + key)
                printAttrs(attr, pre+"|   ")
                h5_tree(val, pre+'|   ', attr)
            else:
                print(pre + '|>> ' + key + ' (%d)' % len(val))
                printAttrs(attr, pre+"|   ")

def getScope():
    scope= cw.scope()

    #If not connected - connect (probably not necessary)
    try:
        if not scope.connectStatus:
            scope.con()
    except NameError:
        scope = cw.scope()

    return scope

def getTarget(scope):
    try:
        target = cw.target(scope)
    except IOError:
        print("INFO: Caught exception on reconnecting to target - attempting to reconnect to scope first.")
        print("INFO: This is a work-around when USB has died without Python knowing. Ignore errors above this line.")
        scope = cw.scope()
        target = cw.target(scope)

    print("INFO: Found ChipWhisperer")

    print("BAUD RATE: " + str(target.baud))
    #target.baud = 9600

    return target

def setProgrammer():
    if "STM" in PLATFORM or PLATFORM == "CWLITEARM" or PLATFORM == "CWNANO":
        prog = cw.programmers.STM32FProgrammer
    elif PLATFORM == "CW303" or PLATFORM == "CWLITEXMEGA":
        prog = cw.programmers.XMEGAProgrammer
    else:
        prog = None

    return prog

def setupScope(scope):
    scope.default_setup()
    scope.adc.samples = 24000 #2000
    def reset_target(scope):
        if PLATFORM == "CW303" or PLATFORM == "CWLITEXMEGA":
            scope.io.pdic = 'low'
            time.sleep(0.05)
            scope.io.pdic = 'high_z' #XMEGA doesn't like pdic driven high
            time.sleep(0.05)
        else:
            scope.io.nrst = 'low'
            time.sleep(0.05)
            scope.io.nrst = 'high_z'
            time.sleep(0.05)

def programTarget(scope, prog, hexfile):
    cw.program_target(scope, prog, hexfile)

#region Utility Functions

#Das hier für Returns von CW
def msgToString(msg):
    if msg == None:
        return None
    i = 0
    for byte in msg:
        if(byte != 0):
            i+=1
        else:
            break
    return msg[0:i].decode()

#Das hier für KTP Werte
def msgToHex(msg):
    retMsg = ""
    if msg == None:
        return None
    for byte in msg:
        temp = hex(byte).replace("0x", "")
        if(len(temp) != 2):
            temp = "0"+temp
        retMsg += temp
    return retMsg.upper()

#endregion

#%% Setup CW
scope = getScope()
target = getTarget(scope)
prog = setProgrammer()
setupScope(scope)

#%% Program Target
hexfile = "program_files/ECB_AES-{}.hex".format(PLATFORM)
programTarget(scope, prog, hexfile)

#%% Disconnect CW, call when finished
#scope.dis()
#target.dis()

#%% Create Training Data Set
# Random Key + PTX
# Templates 
# ECB Round: "program_files/ECB_AES_round_template.npy"
dataSetSize = 200000

ptxs = []
baseKeys = []
baseTraces = []


ktp = cw.ktp.Basic()
ktp.fixed_key = False

#Only Acquire Data
for dataIndex in range(dataSetSize):

    enc_key, ptx = ktp.next()
    baseKeys.append(enc_key)
    ptxs.append(ptx)
    target.simpleserial_write('k', enc_key)	#Set Enc Key
    ret = msgToString(target.simpleserial_read('r', 32, timeout=5000))
    scope.arm()
    target.simpleserial_write('c', ptx)
    ret = scope.capture()
    trace = scope.get_last_trace()

    baseTraces.append(trace)

    if(dataIndex % 10000 == 0):
        print("Reached Sample: " + str(dataIndex))
        print("Current RAM Usage: " + str(psutil.virtual_memory().percent))

    if((dataIndex+1) % 100000 == 0 and dataIndex > 0):
        np.save("datasets/ptxs_" + str(dataIndex+1) + ".npy", np.array(ptxs))
        np.save("datasets/keys_" + str(dataIndex+1) + ".npy", np.array(baseKeys))
        np.save("datasets/traces_" + str(dataIndex+1) + ".npy", np.array(baseTraces))

        #Delete Current Data
        del ptxs
        del baseKeys
        del baseTraces
        gc.collect()
        ptxs = []
        baseKeys = []
        baseTraces = []

#%% Combine Files No Traces
allPtxs = None
allBaseKeys = None

traceIndex = 0
for setIndex in [100000,200000]:
    if(allPtxs is None):
        allPtxs = np.load("datasets/ptxs_" + str(setIndex) + ".npy")
        allBaseKeys = np.load("datasets/keys_" + str(setIndex) + ".npy")
    else:
        allPtxs = np.concatenate((allPtxs, np.load("datasets/ptxs_" + str(setIndex) + ".npy")))
        allBaseKeys = np.concatenate((allBaseKeys, np.load("datasets/keys_" + str(setIndex) + ".npy")))

np.save("datasets/ptxs.npy", np.array(allPtxs))
np.save("datasets/keys.npy", np.array(allBaseKeys))

#%% Combine Files Traces
traceContainer = np.empty(shape=(200000,24000))
np.save("datasets/tracesContainer.npy", traceContainer)
allBaseTraces = np.load("datasets/tracesContainer.npy", mmap_mode="r+")

traceIndex = 0
for setIndex in [100000,200000]:
    readArray = np.load("datasets/traces_" + str(setIndex) + ".npy", mmap_mode="r")
    for t in readArray:
        allBaseTraces[traceIndex] = t
        traceIndex += 1

np.save("datasets/traces.npy", np.array(allBaseTraces))

#%% Test
testArray = np.load("datasets/tracesContainer.npy", mmap_mode="r")
traceIndex = 0
for setIndex in [100000,200000]:
    readArray = np.load("datasets/traces_" + str(setIndex) + ".npy", mmap_mode="r")
    for i in range(len(readArray)):
        if(not np.array_equal(testArray[traceIndex], readArray[i])):
            print(traceIndex)
        traceIndex += 1

#%% Convert into HDF5

#Load Data
ptxs = np.load("datasets/ptxs.npy", mmap_mode="r")
baseKeys = np.load("datasets/keys.npy", mmap_mode="r")
baseTraces = np.load("datasets/traces.npy", mmap_mode="r")

template = np.load("program_files/ECB_AES_round_template.npy")
fileName = "datasets/ECB_AES_Main.hdf"

roundLocs = []
intData = []
keys = []

#Split into rounds !!ASSUMPTION: Exact Synchronization!!
corrs = correlate(baseTraces[0], template, range(len(baseTraces[0]) - len(template)))
corr_peaks, peak_heights = signal.find_peaks(corrs, distance=len(baseTraces[0])/10, height=0.8)

# plt.figure()
# plt.plot(trace)
# plt.vlines(corr_peaks, ymin=min(trace), ymax=max(trace), color="tab:red")
# plt.show()

if(len(intData) == 0):
    for p in corr_peaks:
        intData.append([]) 

for i, p in enumerate(corr_peaks):
    roundLocs.append((p,p+len(template)))

for dataIndex in range(len(ptxs)):
    
    if(dataIndex % 1000 == 0):
        print("Current Index: " + str(dataIndex))

    #Get Data (ONLY FOR TINYAES!)

    #DEBUG
    #print("PTX: " + ptx.hex())
    #print("Key: " + enc_key.hex())

    intermediateData = []
    expandedKey = aes.expandKey(baseKeys[dataIndex])
    keys.append(expandedKey)
    state = copy(list(ptxs[dataIndex]))
    aes.addRoundKey(state, expandedKey[0:16])
    #print("After ARK: " + state.hex())
    for i in range(1, len(corr_peaks)+1):
        #print("\n ROUND " + str(i-1))
        roundData = []
        aes.subBytes(state)
        #print("After SB: " + state.hex())
        roundData.append(copy(state))
        aes.shiftRows(state)
        #print("After SR: " + state.hex())
        roundData.append(copy(state))
        aes.mixColumns(state, False)
        #print("After MC: " + state.hex())
        roundData.append(copy(state))
        aes.addRoundKey(state, expandedKey[16*i:16*i+16])
        #print("After ARK: " + state.hex())
        roundData.append(copy(state))
        intData[i-1].append(roundData)

#Build HDF5 File
if(os.path.isfile(fileName)):
    raise Exception("A file with the name " + fileName + " already exists!")
hdf5File = h5py.File(fileName, 'a', track_order=True)
hdf5File.create_dataset("plaintexts", data=np.array(ptxs), chunks=True)#, compression="gzip", compression_opts=9)
hdf5File.create_dataset("keys", data=np.array(baseKeys), chunks=True)#, compression="gzip", compression_opts=9)
hdf5File.create_dataset("traces", data=np.array(baseTraces), chunks=True)#, compression="gzip", compression_opts=9)
hdf5File.create_dataset("roundLocs", data=np.array(roundLocs), chunks=True)#, compression="gzip", compression_opts=9)
traceGrp = hdf5File.create_group("traceData", track_order=True)
for i in range(len(roundLocs)):
    roundGrp = traceGrp.create_group("Round" + str(i), track_order=True)
    #First AddRoundKey is skipped
    roundGrp.create_dataset("roundKeys", data=np.array(keys)[:,i*16+16:i*16+32], chunks=True)#, compression="gzip", compression_opts=9)
    intGrp = roundGrp.create_group("intermediateData", track_order=True)
    intGrp.create_dataset("SubBytes", data=np.array(intData)[i,:,0], chunks=True)#, compression="gzip", compression_opts=9)
    intGrp.create_dataset("ShiftRows", data=np.array(intData)[i,:,1], chunks=True)#, compression="gzip", compression_opts=9)
    intGrp.create_dataset("MixColumns", data=np.array(intData)[i,:,2], chunks=True)#, compression="gzip", compression_opts=9)
    intGrp.create_dataset("AddRoundKey", data=np.array(intData)[i,:,3], chunks=True)#, compression="gzip", compression_opts=9)

h5_tree(hdf5File)
hdf5File.close()

#%% Verify Encryption

from random import randint

fileName = "datasets/ECB_AES_Main.hdf"
file = h5py.File(fileName, "r")
for index in [randint(0, 199999) for x in range(0,20)]:
    print("PTX: " + str("".join([hex(x)[2:].zfill(2) for x in file["plaintexts"][index]])))
    print("KEY: " + str("".join([hex(x)[2:].zfill(2) for x in file["keys"][index]])))
    print("CTX: " + str("".join([hex(x)[2:].zfill(2) for x in file["traceData/Round7/intermediateData/AddRoundKey"][index]])))
    print("\n")
file.close()

#%% Check Traces
file = h5py.File(fileName, "r")
for index in [0,100, 5000, 8500]:
    plt.figure(figsize=(10,8))
    for offset in range(5):
        plt.plot(file["traces"][index + offset*100000])
    plt.show()
file.close()

#%%
#================== Validation Data Creation ====================

dataSetSize = 10000
dataSetNum = 10

ktp = cw.ktp.Basic()
ktp.fixed_key = False

template = np.load("program_files/ECB_AES_round_template.npy")

#Create Datasets directly
for setIndex in range(dataSetNum):

    enc_key = ktp.next_key()
    target.simpleserial_write('k', enc_key)	#Set Enc Key
    ret = msgToString(target.simpleserial_read('r', 32, timeout=5000))
    ptxs = []
    baseTraces = []

    for dataIndex in range(dataSetSize):

        ptx = ktp.next_text()
        ptxs.append(ptx)
        scope.arm()
        target.simpleserial_write('c', ptx)
        ret = scope.capture()
        trace = scope.get_last_trace()
        baseTraces.append(trace)

    fileName = "datasets_Musab/cum_validation_data_" + str(setIndex) + ".hdf"

    roundLocs = []
    intData = []
    keys = []

    #Split into rounds !!ASSUMPTION: Exact Synchronization!!
    corrs = correlate(baseTraces[0], template, range(len(baseTraces[0]) - len(template)))
    corr_peaks, peak_heights = signal.find_peaks(corrs, distance=len(baseTraces[0])/10, height=0.65)

    if(len(intData) == 0):
        for p in corr_peaks:
            intData.append([]) 

    for i, p in enumerate(corr_peaks):
        roundLocs.append((p,p+len(template)))

    expandedKey = aes.expandKey(enc_key)
    for dataIndex in range(len(ptxs)):
        intermediateData = []
        state = copy(list(ptxs[dataIndex]))
        aes.addRoundKey(state, expandedKey[0:16])
        #print("After ARK: " + state.hex())
        for i in range(1, len(corr_peaks)+1):
            #print("\n ROUND " + str(i-1))
            roundData = []
            aes.subBytes(state)
            #print("After SB: " + state.hex())
            roundData.append(copy(state))
            aes.shiftRows(state)
            #print("After SR: " + state.hex())
            roundData.append(copy(state))
            aes.mixColumns(state, False)
            #print("After MC: " + state.hex())
            roundData.append(copy(state))
            aes.addRoundKey(state, expandedKey[16*i:16*i+16])
            #print("After ARK: " + state.hex())
            roundData.append(copy(state))
            intData[i-1].append(roundData)

    if(os.path.isfile(fileName)):
        raise Exception("A file with the name " + fileName + " already exists!")
    hdf5File = h5py.File(fileName, 'a', track_order=True)
    hdf5File.create_dataset("plaintexts", data=np.array(ptxs), chunks=True, compression="gzip", compression_opts=9)
    hdf5File.create_dataset("key", data=np.array(enc_key), chunks=True, compression="gzip", compression_opts=9)
    hdf5File.create_dataset("traces", data=np.array(baseTraces), chunks=True, compression="gzip", compression_opts=9)
    hdf5File.create_dataset("roundLocs", data=np.array(roundLocs), chunks=True, compression="gzip", compression_opts=9)
    traceGrp = hdf5File.create_group("traceData", track_order=True)
    for i in range(len(roundLocs)):
        roundGrp = traceGrp.create_group("Round" + str(i), track_order=True)
        #First AddRoundKey is skipped
        roundGrp.create_dataset("roundKey", data=np.array(expandedKey)[i*16+16:i*16+32], chunks=True, compression="gzip", compression_opts=9)
        intGrp = roundGrp.create_group("intermediateData", track_order=True)
        intGrp.create_dataset("SubBytes", data=np.array(intData)[i,:,0], chunks=True, compression="gzip", compression_opts=9)
        intGrp.create_dataset("ShiftRows", data=np.array(intData)[i,:,1], chunks=True, compression="gzip", compression_opts=9)
        intGrp.create_dataset("MixColumns", data=np.array(intData)[i,:,2], chunks=True, compression="gzip", compression_opts=9)
        intGrp.create_dataset("AddRoundKey", data=np.array(intData)[i,:,3], chunks=True, compression="gzip", compression_opts=9)

    h5_tree(hdf5File)
    hdf5File.close()

#%% Verify Encryption

from random import randint

files = os.listdir("datasets_Musab")
for filename in files:
    #Only HDF5 files
    if(not "cum" in filename):
        continue

    file = h5py.File("datasets_Musab" + os.sep + filename, "r")
    print(filename)
    for index in [randint(0, 1000) for x in range(0,3)]:
        print("PTX: " + str("".join([hex(x)[2:].zfill(2) for x in file["plaintexts"][index]])))
        print("KEY: " + str("".join([hex(x)[2:].zfill(2) for x in file["key"]])))
        print("CTX: " + str("".join([hex(x)[2:].zfill(2) for x in file["traceData/Round7/intermediateData/AddRoundKey"][index]])))
        print("\n")
    file.close()

#%% Verify Cumulative Attackability (via CPA)

#region CPA Stuff
import numpy as np
from tqdm import tnrange

sbox = [
    # 0    1    2    3    4    5    6    7    8    9    a    b    c    d    e    f
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76, # 0
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0, # 1
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15, # 2
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75, # 3
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84, # 4
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf, # 5
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8, # 6
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2, # 7
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73, # 8
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb, # 9
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79, # a
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08, # b
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a, # c
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e, # d
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf, # e
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16  # f
]

def aes_internal(inputdata, key):
    return sbox[inputdata ^ key]

HW = [bin(n).count("1") for n in range(0, 256)]

def mean(X):
    return np.sum(X, axis=0)/len(X)

def std_dev(X, X_bar):
    return np.sqrt(np.sum((X-X_bar)**2, axis=0))

def cov(X, X_bar, Y, Y_bar):
    return np.sum((Y-Y_bar)*(X-X_bar), axis=0)

def attack(trc_array, txt_array):
    trace_array = np.array(trc_array)
    t_bar = np.sum(trace_array, axis=0)/len(trace_array)
    o_t = np.sqrt(np.sum((trace_array - t_bar)**2, axis=0))

    cparefs = [0] * 16 #put your key byte guess correlations here
    bestguess = [0] * 16 #put your key byte guesses here

    cpaLocs = [0] * 16 #For showing where the Correlation is

    for bnum in range(0, 16):
        maxcpa = [0] * 256
        maxcpaLoc = [0] * 256 #For CpaLocs
        for kguess in range(0, 256):
            hws = np.array([[HW[aes_internal(textin[bnum],kguess)] for textin in txt_array]]).transpose()
            hws_bar = mean(hws)
            o_hws = std_dev(hws, hws_bar)
            if(o_hws == 0 and bnum < 8):
                o_hws = [1.]
            cpaoutput = cov(trace_array, t_bar, hws, hws_bar)/(o_t*o_hws)
            maxcpa[kguess] =  max(abs(cpaoutput))
            maxcpaLoc[kguess] = np.argmax(abs(cpaoutput)) #For CpaLocs

        bestguess[bnum] = np.argmax(maxcpa)
        cparefs[bnum] = max(maxcpa)
        cpaLocs[bnum] = maxcpaLoc[np.argmax(maxcpa)] #For CpaLocs

    print("Best Key Guess: ", end="")
    for b in bestguess: print("%02x " % b, end="")
    print("\n", cparefs)

    return cpaLocs #For CpaLocs
#endregion

files = os.listdir("datasets_Musab")
for filename in files:
    #Only HDF5 files
    if(not "cum" in filename):
        continue

    file = h5py.File("datasets_Musab" + os.sep + filename, "r")
    print(filename)
    attack(file["traces"], file["plaintexts"])
    for b in np.array(file["key"]): print("%02x " % b, end="")
    print("\n")

#%% Create Tempalte
#================== Template Data ====================
#First Round ECB Template: [965:3642]

traceSet = np.array(traces)[:, 965:3642]
meanTrace = np.mean(traceSet, axis=0)

plt.figure(figsize=(18,14))
for tr in traces[:10]:
    plt.plot(tr)
plt.plot(range(965,3642), meanTrace, linewidth=3, linestyle="dashed")
plt.show()

fileName = "program_files/ECB_AES_round_template.npy"
if(os.path.isfile(fileName)):
    raise Exception("A file with the name " + fileName + " already exists!")
np.save(fileName, meanTrace)

# %% Check File
dataFile = h5py.File("/scratch-local/research_and_papers/ML_exploration/sca-ml-pipeline/datasets/ECB_AES_smallTest.hdf", "r")

for i in range(8):
    plt.figure()
    for j in range(10):
        plt.plot(dataFile["traceData/Round" + str(i) + "/traces"][j])
    plt.show()

# %% Plot Multiple Rounds
plt.figure()
for i in range(8):
    plt.plot(dataFile["traceData/Round" + str(i) + "/traces"][0])
plt.show()

# %%
