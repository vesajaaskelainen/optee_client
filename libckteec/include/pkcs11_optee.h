/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Vaisala Oyj
 */

#ifndef PKCS11_OPTEE_H
#define PKCS11_OPTEE_H

#include <pkcs11.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * OP-TEE vendor interface of libckteec
 *
 * Functions of the OP-TEE PKCS#11 TA that PKCS#11 does not define, offered
 * as a PKCS#11 v3 interface of their own:
 *
 *	CK_INTERFACE_PTR itf = NULL;
 *	CK_OPTEE_FUNCTION_LIST_PTR fl = NULL;
 *
 *	if (C_GetInterface((CK_UTF8CHAR_PTR)CKTEEC_VENDOR_INTERFACE_NAME,
 *			   NULL, &itf, 0) == CKR_OK)
 *		fl = itf->pFunctionList;
 *
 * The library must be initialized (C_Initialize()) before its functions
 * are called. Applications that do not ask for the interface see nothing
 * of it but its entry in C_GetInterfaceList().
 */
#define CKTEEC_VENDOR_INTERFACE_NAME	"Vendor OP-TEE"

#define CK_OPTEE_FUNCTION_LIST_VERSION_MAJOR	1
#define CK_OPTEE_FUNCTION_LIST_VERSION_MINOR	0

/*
 * Statistics of a token, of the cache of object attributes and of the TA
 * memory, from C_OpteeGetTokenStats()
 *
 * The TA heap holds, for each token object stored, its bookkeeping and its
 * search index: the metadata, which limits the number of objects the
 * tokens can hold. The attributes of the objects in use are cached in an
 * arena apart from the heap. Counters count from the start of the TA;
 * estimates are of the allocations the TA makes, without the
 * fragmentation of the heap.
 *
 * ulTokenObjects:	token objects stored in this token
 * ulObjects:		token objects stored in all tokens of the TA
 * ulObjectsLoaded:	of these, those whose attributes are in memory
 * ulObjectsIndexed:	of these, those with a search index
 * ulHeapSize:		TA heap, in bytes
 * ulHeapReserve:	part of it kept for the operations, not for objects
 * ulMetadataSize:	estimated heap used by the metadata of all objects
 * ulObjectsLeft:	estimated number of objects that can still be
 *			stored, at the average metadata size per object
 * ulCacheSize:		arena of the attribute cache, in bytes, 0 without
 * ulCacheUsed:		bytes of attributes in it
 * ulCachePeak:		highest ulCacheUsed since the TA started
 * ulCacheHits:		uses of an object whose attributes were in memory
 * ulCacheLoads:	loads of attributes from secure storage
 * ulCacheEvictions:	attributes dropped from memory to make room
 * ulTeeKeys:		TEE key objects kept for later operations
 * ulTeeKeysMax:	the most kept
 */
typedef struct CK_OPTEE_TOKEN_STATS {
	CK_ULONG ulTokenObjects;
	CK_ULONG ulObjects;
	CK_ULONG ulObjectsLoaded;
	CK_ULONG ulObjectsIndexed;
	CK_ULONG ulHeapSize;
	CK_ULONG ulHeapReserve;
	CK_ULONG ulMetadataSize;
	CK_ULONG ulObjectsLeft;
	CK_ULONG ulCacheSize;
	CK_ULONG ulCacheUsed;
	CK_ULONG ulCachePeak;
	CK_ULONG ulCacheHits;
	CK_ULONG ulCacheLoads;
	CK_ULONG ulCacheEvictions;
	CK_ULONG ulTeeKeys;
	CK_ULONG ulTeeKeysMax;
} CK_OPTEE_TOKEN_STATS;

typedef CK_OPTEE_TOKEN_STATS *CK_OPTEE_TOKEN_STATS_PTR;

/*
 * Function list of the interface; it starts with its version. The
 * functions are reached through it only, the library does not export them.
 *
 * C_OpteeGetTokenStats() - Statistics of the token in slot @slotID
 *	Return CKR_OK, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_SLOT_ID_INVALID,
 *	CKR_ARGUMENTS_BAD (@pStats NULL), CKR_HOST_MEMORY, CKR_DEVICE_ERROR,
 *	or CKR_GENERAL_ERROR, which is also the result with a TA older than
 *	the statistics.
 */
typedef struct CK_OPTEE_FUNCTION_LIST {
	CK_VERSION version;
	CK_RV (*C_OpteeGetTokenStats)(CK_SLOT_ID slotID,
				      CK_OPTEE_TOKEN_STATS_PTR pStats);
} CK_OPTEE_FUNCTION_LIST;

typedef CK_OPTEE_FUNCTION_LIST *CK_OPTEE_FUNCTION_LIST_PTR;

#ifdef __cplusplus
}
#endif

#endif /*PKCS11_OPTEE_H*/
