// The subset of the PKCS#11 v2.40 ABI that this module implements.
//
// Everything is laid out as the standard requires on Unix: default struct packing and a 64-bit
// CK_ULONG. Functions the module does not implement stay untyped in CK_FUNCTION_LIST, but their
// order is part of the ABI and must not change.
#ifndef CAYK_PKCS11_H
#define CAYK_PKCS11_H

typedef unsigned long CK_ULONG;
typedef unsigned char CK_BYTE;
typedef CK_BYTE CK_BBOOL;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_FLAGS;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_OBJECT_HANDLE;
typedef CK_ULONG CK_MECHANISM_TYPE;
typedef CK_ULONG CK_ATTRIBUTE_TYPE;

typedef struct CK_VERSION {
    CK_BYTE major;
    CK_BYTE minor;
} CK_VERSION;

typedef struct CK_INFO {
    CK_VERSION cryptokiVersion;
    CK_BYTE manufacturerID[32];
    CK_FLAGS flags;
    CK_BYTE libraryDescription[32];
    CK_VERSION libraryVersion;
} CK_INFO;

typedef struct CK_SLOT_INFO {
    CK_BYTE slotDescription[64];
    CK_BYTE manufacturerID[32];
    CK_FLAGS flags;
    CK_VERSION hardwareVersion;
    CK_VERSION firmwareVersion;
} CK_SLOT_INFO;

typedef struct CK_TOKEN_INFO {
    CK_BYTE label[32];
    CK_BYTE manufacturerID[32];
    CK_BYTE model[16];
    CK_BYTE serialNumber[16];
    CK_FLAGS flags;
    CK_ULONG ulMaxSessionCount;
    CK_ULONG ulSessionCount;
    CK_ULONG ulMaxRwSessionCount;
    CK_ULONG ulRwSessionCount;
    CK_ULONG ulMaxPinLen;
    CK_ULONG ulMinPinLen;
    CK_ULONG ulTotalPublicMemory;
    CK_ULONG ulFreePublicMemory;
    CK_ULONG ulTotalPrivateMemory;
    CK_ULONG ulFreePrivateMemory;
    CK_VERSION hardwareVersion;
    CK_VERSION firmwareVersion;
    CK_BYTE utcTime[16];
} CK_TOKEN_INFO;

typedef struct CK_SESSION_INFO {
    CK_SLOT_ID slotID;
    CK_ULONG state;
    CK_FLAGS flags;
    CK_ULONG ulDeviceError;
} CK_SESSION_INFO;

typedef struct CK_MECHANISM_INFO {
    CK_ULONG ulMinKeySize;
    CK_ULONG ulMaxKeySize;
    CK_FLAGS flags;
} CK_MECHANISM_INFO;

typedef struct CK_ATTRIBUTE {
    CK_ATTRIBUTE_TYPE type;
    void *pValue;
    CK_ULONG ulValueLen;
} CK_ATTRIBUTE;

typedef struct CK_MECHANISM {
    CK_MECHANISM_TYPE mechanism;
    void *pParameter;
    CK_ULONG ulParameterLen;
} CK_MECHANISM;

typedef CK_RV (*CK_UNSUPPORTED)(void);

typedef struct CK_FUNCTION_LIST {
    CK_VERSION version;
    CK_RV (*C_Initialize)(void *pInitArgs);
    CK_RV (*C_Finalize)(void *pReserved);
    CK_RV (*C_GetInfo)(CK_INFO *pInfo);
    CK_RV (*C_GetFunctionList)(struct CK_FUNCTION_LIST **ppFunctionList);
    CK_RV (*C_GetSlotList)(CK_BBOOL tokenPresent, CK_SLOT_ID *pSlotList, CK_ULONG *pulCount);
    CK_RV (*C_GetSlotInfo)(CK_SLOT_ID slotID, CK_SLOT_INFO *pInfo);
    CK_RV (*C_GetTokenInfo)(CK_SLOT_ID slotID, CK_TOKEN_INFO *pInfo);
    CK_RV (*C_GetMechanismList)(CK_SLOT_ID slotID, CK_MECHANISM_TYPE *pMechanismList, CK_ULONG *pulCount);
    CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID slotID, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO *pInfo);
    CK_UNSUPPORTED C_InitToken;
    CK_UNSUPPORTED C_InitPIN;
    CK_UNSUPPORTED C_SetPIN;
    CK_RV (*C_OpenSession)(CK_SLOT_ID slotID, CK_FLAGS flags, void *pApplication, void *Notify, CK_SESSION_HANDLE *phSession);
    CK_RV (*C_CloseSession)(CK_SESSION_HANDLE hSession);
    CK_RV (*C_CloseAllSessions)(CK_SLOT_ID slotID);
    CK_RV (*C_GetSessionInfo)(CK_SESSION_HANDLE hSession, CK_SESSION_INFO *pInfo);
    CK_UNSUPPORTED C_GetOperationState;
    CK_UNSUPPORTED C_SetOperationState;
    CK_RV (*C_Login)(CK_SESSION_HANDLE hSession, CK_ULONG userType, CK_BYTE *pPin, CK_ULONG ulPinLen);
    CK_RV (*C_Logout)(CK_SESSION_HANDLE hSession);
    CK_UNSUPPORTED C_CreateObject;
    CK_UNSUPPORTED C_CopyObject;
    CK_UNSUPPORTED C_DestroyObject;
    CK_UNSUPPORTED C_GetObjectSize;
    CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject, CK_ATTRIBUTE *pTemplate, CK_ULONG ulCount);
    CK_UNSUPPORTED C_SetAttributeValue;
    CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE hSession, CK_ATTRIBUTE *pTemplate, CK_ULONG ulCount);
    CK_RV (*C_FindObjects)(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE *phObject, CK_ULONG ulMaxObjectCount, CK_ULONG *pulObjectCount);
    CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE hSession);
    CK_UNSUPPORTED C_EncryptInit;
    CK_UNSUPPORTED C_Encrypt;
    CK_UNSUPPORTED C_EncryptUpdate;
    CK_UNSUPPORTED C_EncryptFinal;
    CK_UNSUPPORTED C_DecryptInit;
    CK_UNSUPPORTED C_Decrypt;
    CK_UNSUPPORTED C_DecryptUpdate;
    CK_UNSUPPORTED C_DecryptFinal;
    CK_UNSUPPORTED C_DigestInit;
    CK_UNSUPPORTED C_Digest;
    CK_UNSUPPORTED C_DigestUpdate;
    CK_UNSUPPORTED C_DigestKey;
    CK_UNSUPPORTED C_DigestFinal;
    CK_RV (*C_SignInit)(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey);
    CK_RV (*C_Sign)(CK_SESSION_HANDLE hSession, CK_BYTE *pData, CK_ULONG ulDataLen, CK_BYTE *pSignature, CK_ULONG *pulSignatureLen);
    CK_UNSUPPORTED C_SignUpdate;
    CK_UNSUPPORTED C_SignFinal;
    CK_UNSUPPORTED C_SignRecoverInit;
    CK_UNSUPPORTED C_SignRecover;
    CK_UNSUPPORTED C_VerifyInit;
    CK_UNSUPPORTED C_Verify;
    CK_UNSUPPORTED C_VerifyUpdate;
    CK_UNSUPPORTED C_VerifyFinal;
    CK_UNSUPPORTED C_VerifyRecoverInit;
    CK_UNSUPPORTED C_VerifyRecover;
    CK_UNSUPPORTED C_DigestEncryptUpdate;
    CK_UNSUPPORTED C_DecryptDigestUpdate;
    CK_UNSUPPORTED C_SignEncryptUpdate;
    CK_UNSUPPORTED C_DecryptVerifyUpdate;
    CK_UNSUPPORTED C_GenerateKey;
    CK_UNSUPPORTED C_GenerateKeyPair;
    CK_UNSUPPORTED C_WrapKey;
    CK_UNSUPPORTED C_UnwrapKey;
    CK_UNSUPPORTED C_DeriveKey;
    CK_UNSUPPORTED C_SeedRandom;
    CK_UNSUPPORTED C_GenerateRandom;
    CK_UNSUPPORTED C_GetFunctionStatus;
    CK_UNSUPPORTED C_CancelFunction;
    CK_UNSUPPORTED C_WaitForSlotEvent;
} CK_FUNCTION_LIST;

#endif
