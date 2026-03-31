/*
 * PrecacheExtended.dll — Reconstructed C source
 *
 * MetaHook plugin for GoldSrc (Half-Life 1) engine.
 * Extends the precache system limits from 512 to 4096 for sounds and models,
 * and the resource list limit from 1280 to 5120.
 *
 * Build date (from binary): 2026-03-15T21:08:23
 * Plugin API: METAHOOK_PLUGIN_API_VERSION004
 * Architecture: x86 (32-bit), MSVC compiled
 *
 * Reverse engineered from PrecacheExtended.dll
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * ========================================================================= */

#define MAX_PRECACHE_ORIG       512     /* Engine's original precache limit */
#define MAX_PRECACHE_EX         4096    /* Extended precache limit (0x1000) */
#define MAX_RESOURCES_ORIG      1280    /* Engine's original resource limit (0x500) */
#define MAX_RESOURCES_EX        5120    /* Extended resource limit (0x1400) */
#define MAX_RESOURCE_ENTRIES    0xFFF
#define RESOURCE_STRUCT_SIZE    0x88    /* sizeof(resource_t) = 136 bytes */

#define EXTENDED_RES_ALLOC_SIZE 0xAA000 /* MAX_RESOURCES_EX * RESOURCE_STRUCT_SIZE */
#define PRECACHE_ARRAY_SIZE     0x4000  /* MAX_PRECACHE_EX * sizeof(void*) */

#define PLUGIN_INTERFACE_NAME   "METAHOOK_PLUGIN_API_VERSION004"
#define BUILD_DATE_STRING       "2026-03-15T21:08:23"
#define DIAG_LOG_FILENAME       "clientprecache_diag.log"

/* =========================================================================
 * Forward declarations & Types
 * ========================================================================= */

typedef unsigned char byte;
typedef unsigned int  uint;
typedef int           qboolean;

typedef void *(*CreateInterfaceFn)(const char *pName, int *pReturnCode);

typedef struct InterfaceReg_s {
    CreateInterfaceFn   m_CreateFn;
    const char         *m_pName;
    struct InterfaceReg_s *m_pNext;
} InterfaceReg_t;

/* GoldSrc resource_t structure (136 bytes / 0x88) */
typedef struct resource_s {
    char        szFileName[64];     /* 0x00 */
    int         type;               /* 0x40  resourcetype_t */
    int         nIndex;             /* 0x44 */
    int         nDownloadSize;      /* 0x48 */
    byte        ucFlags;            /* 0x4C */
    byte        rgucMD5_hash[16];   /* 0x4D */
    byte        playernum;          /* 0x5D */
    byte        rguc_reserved[32];  /* 0x5E */
    void       *pNext;              /* 0x80  (actually struct resource_s*) */
    void       *pPrev;              /* 0x84 */
} resource_t;

/* Module section info (8 ints per module) */
typedef struct {
    uint    dwModuleBase;       /* +0x00 */
    uint    dwModuleSize;       /* +0x04 */
    uint    dwTextBase;         /* +0x08 */
    uint    dwTextSize;         /* +0x0C */
    uint    dwDataBase;         /* +0x10 */
    uint    dwDataSize;         /* +0x14 */
    uint    dwRdataBase;        /* +0x18 */
    uint    dwRdataSize;        /* +0x1C */
} ModuleInfo_t;

/*
 * MetaHook API function table (accessed via offsets from g_pMetaHookAPI).
 * Offset map (from decompiled vtable accesses):
 *
 *  [0x00]  UninstallHook(hook_handle)
 *  [0x04]  InlineHook(target, detour, &original)  -> returns hook_handle
 *  ...
 *  [0x20]  GetEngineModule()          -> module base
 *  [0x24]  GetEngineModuleSize()      -> module size
 *  [0x28]  SearchPattern(base, size, pattern, patlen) -> address or 0
 *  ...
 *  [0x34]  WriteMemory(dest, src, len)
 *  ...
 *  [0x40]  GetEngineBuildNumber()     -> int
 *  ...
 *  [0x58]  GetVideoMode() or InitVideoMode()
 *  ...
 *  [0x64]  GetSectionByName(module, name, &size) -> base
 *  ...
 *  [0x78]  GetServerModule()          -> server module base
 *  [0x7C]  GetServerModuleSize()      -> server module size
 *  ...
 *  [0x98]  Con_Printf(fmt, ...)
 *  ...
 *  [0x124] GetClientModule()          -> client module base (or server dll)
 *  [0x128] GetClientModuleSize()
 *  [0x12C] GetServerDllModule()       -> (different from hw server)
 *  [0x130] GetServerDllModuleSize()
 */

/* We model the API as an array of function pointers accessed by byte offset */
typedef void **MetaHookAPI_t;

/* Macro to call MetaHookAPI by byte offset */
#define MH_CALL(offset)     (*(void (**)())(((byte*)g_pMetaHookAPI) + (offset)))
#define MH_CALL_RET(offset) (*(uint (**)())(((byte*)g_pMetaHookAPI) + (offset)))

/* =========================================================================
 * Global variables
 * ========================================================================= */

/* Interface registration linked list */
static InterfaceReg_t *g_pInterfaceList = NULL;

/* MetaHook API pointer */
static MetaHookAPI_t g_pMetaHookAPI = NULL;

/* Engine build number */
static int g_nEngineBuildnum = 0;

/* Engine module info (hw.dll / sw.dll) */
static ModuleInfo_t g_EngineModule;

/* Client module info (client.dll) */
static ModuleInfo_t g_ClientModule;

/* Server module info (server DLL from engine side) */
static ModuleInfo_t g_ServerModule;

/* SV_WriteResourceList module info copy */
static ModuleInfo_t g_RLModuleInfo;

/* Engine callback tables (copied from MetaHook) */
static byte g_EngineCallbacks[0x218];   /* engine funcs */
static byte g_ClientCallbacks[0xAC];    /* client funcs */

/* ---- Extended precache arrays (calloc'd) ---- */
static void **g_pModelPrecacheEx   = NULL; /* [MAX_PRECACHE_EX] model name ptrs */
static void **g_pModelStringPoolEx = NULL; /* [MAX_PRECACHE_EX] model string pool */
static byte  *g_pResourceFlagsEx   = NULL; /* [MAX_PRECACHE_EX] resource flags */
static void **g_pSoundPrecacheEx   = NULL; /* [MAX_PRECACHE_EX] sound name ptrs (strdup'd) */
static void **g_pResourceTypeEx    = NULL; /* [0x1FFF * 2] resource type array */
static void **g_pModelHashEx       = NULL; /* [MAX_PRECACHE_EX] model hash */
static void **g_pSoundCacheEx      = NULL; /* [MAX_PRECACHE_EX] sound cache entries */

/* ---- Extended resource list arrays (VirtualAlloc'd) ---- */
static void  *g_pSvResourceListEx  = NULL; /* sv extended resource array */
static void  *g_pClResourceListEx  = NULL; /* cl extended resource array */
static void  *g_pClModelPrecacheEx = NULL; /* cl model precache extended */

/* ---- Engine function pointers found by pattern matching ---- */
static byte  *g_pfnPrecacheModel   = NULL; /* PF_precache_model_I */
static byte  *g_pfnPrecacheSound   = NULL; /* PF_precache_sound_I */
static byte  *g_pfnSV_ModelIndex   = NULL; /* SV_ModelIndex */
static uint   g_pfnPF_setmodel_I   = 0;    /* PF_setmodel_I (found via xref) */
static byte  *g_pfnSV_BuildSoundMsg     = NULL;
static byte  *g_pfnSV_LookupSoundIndex  = NULL;

/* ---- Network message function pointers (found by pattern scan) ---- */
static void (*g_pfnMSG_StartBitWriting)(void *buf, int msgId) = NULL;
static void (*g_pfnMSG_EndBitWriting)(void *buf)              = NULL;
static void (*g_pfnMSG_WriteBits)(uint value, int nbits)      = NULL;
static void (*g_pfnMSG_WriteBitData)(void *data, int nbits)   = NULL;
static void (*g_pfnMSG_WriteBitString)(const char *str)        = NULL;

/* ---- Client-side parsing function pointers ---- */
static void (*g_pfnCL_ReadBits)(void *buf)           = NULL; /* MSG_ReadBits equivalent */
static void (*g_pfnCL_ReadBits2)(int nbits)          = NULL;
static void (*g_pfnCL_ReadBitOrigin)(void *out)      = NULL;
static void (*g_pfnCL_ReadBitData)(void *buf)        = NULL;

/* ---- Sound engine function pointers ---- */
static void (*g_pfnS_FindName)(const char *name, int flag) = NULL;
static void (*g_pfnS_LoadSound)(int handle, int flag)      = NULL;
static void (*g_pfnS_StartDynamicSound)(void)               = NULL;
static byte *g_pfnS_StartStaticSound   = NULL;

/* ---- Pointers into engine data structures ---- */
static int   *g_pMsg_readcount    = NULL; /* &msg_readcount */
static void **g_pCLSoundPrecache  = NULL; /* cl.sound_precache base */
static void  *g_pMsg_readbuf      = NULL; /* message read buffer */

/* ---- Resource list function pointers ---- */
static byte  *g_pfnSV_WriteResourceList = NULL;
static byte  *g_pfnSV_AddResource       = NULL;
static byte  *g_pfnCL_AddResource       = NULL;

/* Resource list network functions (found in SV_WriteResourceList context) */
static void (*g_pfnRL_MSG_WriteByte)(void *buf, int val)        = NULL;
static void (*g_pfnRL_MSG_WriteLong)(void *buf, int val)        = NULL;
static void (*g_pfnRL_MSG_WriteString)(void *buf, const char *) = NULL;
static void (*g_pfnRL_MSG_StartBitWriting)(void *buf)           = NULL;
static void (*g_pfnRL_MSG_EndBitWriting)(void *buf)             = NULL;
static void (*g_pfnRL_MSG_WriteBits)(uint val, int nbits)       = NULL;
static void (*g_pfnRL_MSG_WriteBitString)(void *buf, int nbits) = NULL;
static void (*g_pfnRL_MSG_WriteBitData)(void *data, int nbits)  = NULL;
static void (*g_pfnSV_WriteConsistencyInfo)(void *buf)          = NULL;

/* ---- Pointers into engine data (resource list context) ---- */
static int   *g_pSvNumResources  = NULL; /* &sv.num_resources */
static void  *g_pSvResourceList  = NULL; /* sv.resourcelist */
static int   *g_pClNumResources  = NULL; /* &cl.num_resources */
static void  *g_pClResourceList  = NULL; /* cl.resourcelist */
static uint  *g_pSvServerCount   = NULL; /* &sv.servercount */
static void **g_pSvDownloadUrl   = NULL; /* &sv_downloadurl */

/* ---- Misc engine pointers ---- */
static void (*g_pfnSV_GetEntityIndex)(int ent) = NULL;
static void  *g_pSvModelPrecache  = NULL; /* sv.model_precache (original) */
static void  *g_pSvSoundPrecache  = NULL; /* sv.sound_precache (original) */
static byte  *g_pfnCL_ParseResources = NULL; /* #GameUI_PrecachingResources ref */

/* ---- Hook handles ---- */
static int g_hkPrecacheModel     = 0;
static int g_hkPrecacheSound     = 0;
static int g_hkSV_ModelIndex     = 0;
static int g_hkPF_setmodel_I     = 0;
static int g_hkSV_BuildSoundMsg  = 0;
static int g_hkSV_LookupSoundIndex = 0;
static int g_hkCL_ParseSound     = 0;
static int g_hkCL_ParseResources = 0;
static int g_hkSV_WriteResourceList = 0;

/* ---- Original function pointers (saved by InlineHook) ---- */
static int  (__cdecl *g_origPrecacheSound)(byte *name)  = NULL;
static int  (__cdecl *g_origPrecacheModel)(byte *name)  = NULL;
static int  (__cdecl *g_origSV_ModelIndex)(byte *name)  = NULL;
static void (__cdecl *g_origPF_setmodel_I)(int ent, byte *name) = NULL;
static int  (__cdecl *g_origSV_BuildSoundMsg)(int ent, int chan, byte *sample,
                int vol, float attn, uint flags, int pitch, void *origin, void *dest) = NULL;
static int  (__cdecl *g_origSV_LookupSoundIndex)(byte *name) = NULL;
static void (*g_origCL_ParseSound)(void)  = NULL;
static void (*g_origCL_ParseResources)(void) = NULL;
static void (__cdecl *g_origSV_WriteResourceList)(void *buf) = NULL;

/* Diagnostic log file */
static FILE *g_pDiagLog = NULL;

/* Build date constant */
static const char g_szBuildDate[] = BUILD_DATE_STRING;

/* Fprintf format state buffer */
static byte g_fmtState[256];

/* Default zero origin for memcmp */
static const byte g_vecZeroOrigin[32] = {0};

/* ---- Byte patterns for patching ---- */

/* CMP EAX, 0x500 (original resource limit check) */
static const byte g_patCmpResOrig[5] = { 0x3D, 0x00, 0x05, 0x00, 0x00 };

/* CMP EAX, 0x1400 (extended resource limit check) */
static const byte g_patCmpResNew[5]  = { 0x3D, 0x00, 0x14, 0x00, 0x00 };

/* Overflow disable pattern */
static const byte g_patOverflowCheck[9] = {
    0x3D, 0x00, 0x00, 0x00, 0x08,  /* CMP EAX, 0x08000000 */
    0x7E, 0x0A,                     /* JLE +10 */
    0xC7, 0x05                      /* MOV DWORD [...], ... */
};

/* Jump offset patches: JNE +5 -> JNE +8, JNE +5 -> JNE +12 */
static const byte g_patchJmpShort8  = 0x08;
static const byte g_patchJmpShort12 = 0x0C;

/* String search patterns for finding engine functions */
static const char *g_szPrecacheModelPatterns[] = {
    "PF_precache_model_I: NULL pointer",
    "PF_precache_model_I: Model",
    "PF_precache_model_I: Bad string"
};

static const char *g_szPrecacheSoundPatterns[] = {
    "PF_precache_sound_I: NULL pointer",
    "PF_precache_sound_I: Bad string"
};

static const char *g_szSV_ModelIndexPattern[] = {
    "SV_ModelIndex: model %s not precached"
};

/* =========================================================================
 * Helper / Utility functions
 * ========================================================================= */

static void DiagLog(const char *fmt, ...)
{
    va_list ap;

    if (g_pDiagLog == NULL) {
        g_pDiagLog = fopen(DIAG_LOG_FILENAME, "w");
        if (g_pDiagLog == NULL)
            return;
        setvbuf(g_pDiagLog, NULL, _IONBF, 0);
    }

    va_start(ap, fmt);
    vfprintf(g_pDiagLog, fmt, ap);
    va_end(ap);
}

static void Con_Printf(const char *fmt, ...)
{
    va_list ap;
    void (__cdecl *fn)(const char *fmt, ...);

    fn = (void (__cdecl *)(const char *, ...))MH_CALL(0x98);
    va_start(ap, fmt);
    /* Direct call — engine's Con_Printf is variadic */
    fn(fmt, ap);
    va_end(ap);
}

/* =========================================================================
 * Pattern search helpers
 *
 * These functions scan engine .text/.rdata sections for byte patterns
 * or string references, then walk backwards to find the containing
 * function's entry point (PUSH EBP; MOV EBP,ESP or MOV EDI,EDI etc.)
 * ========================================================================= */

/*
 * SearchPattern: find a string reference in a module's .text section
 * and walk backwards to find the function prologue.
 *
 * pModInfo: pointer to ModuleInfo_t (text+rdata base/size pairs)
 * pRefBase: pointer to the base address to subtract for relocation
 * szPattern: string to search for
 *
 * Returns: function address (rebased) or NULL
 */
static byte *FindFunctionByString(ModuleInfo_t *pModInfo, ModuleInfo_t *pRefBase,
                                  const char *szPattern)
{
    uint dwTextBase = pModInfo->dwRdataBase; /* search rdata first */
    uint dwTextSize = pModInfo->dwRdataSize;
    uint dwTextBase2 = pModInfo->dwTextBase;
    uint dwTextSize2 = pModInfo->dwTextSize;
    size_t len;
    uint match;
    int i;
    byte *p;

    len = strlen(szPattern);

    /* Search rdata for the string, then search text for a reference to it */
    match = MH_CALL_RET(0x28)(dwTextBase, dwTextSize, szPattern, len);
    if (match == 0) {
        /* Fall back to searching in .text (inline string) */
        match = MH_CALL_RET(0x28)(dwTextBase2, dwTextSize2, szPattern, len);
        if (match == 0)
            return NULL;
    }

    /* Now search .text for a CALL/reference that loads this string address */
    i = MH_CALL_RET(0x28)(pModInfo->dwTextBase, pModInfo->dwTextSize, &match, 4);
    if (i == 0)
        return NULL;

    /* Walk backwards from the reference to find function prologue:
     * Looking for PUSH EBP; MOV EBP,ESP (55 8B EC) or MOV EDI,EDI (81 ... EC) */
    for (int j = 1; j < 0x201; j++) {
        p = (byte *)(i - j);
        if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC) {
            /* PUSH EBP; MOV EBP,ESP — standard prologue */
            return p + (*(uint *)pRefBase - *(uint *)pModInfo);
        }
        if (p[0] == 0x81 && p[1] == 0xEC) {
            /* SUB ESP, imm32 — alternative prologue */
            return p + (*(uint *)pRefBase - *(uint *)pModInfo);
        }
    }

    return NULL;
}

/*
 * FindFunctionByStringArray: try multiple string patterns, return first match.
 */
static byte *FindFunctionByStringArray(ModuleInfo_t *pModInfo, ModuleInfo_t *pRefBase,
                                       const char **patterns, int count)
{
    int i;
    byte *result;

    for (i = 0; i < count; i++) {
        result = FindFunctionByString(pModInfo, pRefBase, patterns[i]);
        if (result != NULL)
            return result;
    }
    return NULL;
}

/*
 * ExtractImmediateFromCode: scan for MOV [imm32] or similar and extract
 * the 32-bit immediate operand as a pointer.
 */
static uint ExtractJmpTarget(byte *pCode)
{
    int i;

    if (pCode == NULL)
        return 0;

    for (i = 0; i < 0x1FC; i++) {
        /* Look for opcode pattern: 89 3C B5 => MOV [imm32*4+base], EDI
         * Actually looking for: 0x89 0x3C 0xB5 (specific encoding) */
        if ((pCode[i] == (byte)0x89) && (pCode[i+1] == 0x3C) && (pCode[i+2] == (byte)0xB5)) {
            return *(uint *)(pCode + i + 3);
        }
    }
    return 0;
}

/*
 * ResolveCallTarget: given CALL rel32 instruction, resolve the target.
 */
static uint ResolveCallTarget(void **pModInfo, int offset)
{
    byte *pCode = (byte *)*pModInfo;
    uint target;

    if (pCode[offset] == (byte)0xE8) {
        target = (uint)(pCode + offset + 5) + *(int *)(pCode + offset + 1);
        if (target >= *(uint *)((byte *)pModInfo + 4) &&
            target < *(uint *)((byte *)pModInfo + 4) + *(uint *)((byte *)pModInfo + 8)) {
            return target;
        }
    }
    return 0;
}

/*
 * CollectCallTargets: scan a code region for E8 (CALL rel32) instructions
 * and collect unique call targets within the module's .text range.
 */
static int CollectCallTargets(byte *pCode, int codeLen, ModuleInfo_t *pModInfo,
                              uint *pTargets, int maxTargets)
{
    int count = 0;
    int i, j;
    uint target;
    uint textBase, textEnd;

    if (pCode == NULL)
        return 0;

    textBase = *(uint *)((byte *)pModInfo + 8);
    textEnd  = *(uint *)((byte *)pModInfo + 0xC) + textBase;

    for (i = 0; i < codeLen - 5; i++) {
        if (count >= maxTargets)
            return count;

        if (pCode[i] == (byte)0xE8) {
            target = (uint)(pCode + i + 5) + *(int *)(pCode + i + 1);
            if (target >= textBase && target < textEnd) {
                /* Check for duplicates */
                for (j = 0; j < count; j++) {
                    if (pTargets[j] == target)
                        goto next;
                }
                pTargets[count++] = target;
            }
        }
    next:;
    }
    return count;
}

/* =========================================================================
 * Engine function discovery
 *
 * Scans the engine binary for known function signatures using string
 * references and opcode patterns.
 * ========================================================================= */

/*
 * DiscoverNetworkFunctions: Find MSG_StartBitWriting, MSG_EndBitWriting,
 * MSG_WriteBits, MSG_WriteBitData, MSG_WriteBitString by analyzing the
 * call pattern in SV_BuildSoundMsg and cross-referencing.
 */
static void DiscoverNetworkFunctions(ModuleInfo_t *pModInfo)
{
    byte *pCode;
    uint callTargets[64];
    uint dwTextBase, dwTextEnd;
    int numTargets, i, j;
    uint bestTarget = 0;
    uint secondTarget = 0;
    int foundIdx = -1;
    qboolean bFoundSecond;
    int searchStart;

    if (g_pfnSV_BuildSoundMsg == NULL)
        return;

    /* Already found? */
    if (g_pfnMSG_StartBitWriting && g_pfnMSG_EndBitWriting &&
        g_pfnMSG_WriteBits && g_pfnMSG_WriteBitData && g_pfnMSG_WriteBitString)
        return;

    dwTextBase = pModInfo->dwTextBase;
    dwTextEnd  = pModInfo->dwTextSize + dwTextBase;
    pCode = g_pfnSV_BuildSoundMsg;

    memset(callTargets, 0, sizeof(callTargets));

    /* Collect all CALL targets from SV_BuildSoundMsg */
    numTargets = 0;
    for (i = 0; i < 0x4AB; i++) {
        if (numTargets >= 64)
            break;
        if (pCode[i] == (byte)0xE8) {
            uint target = (uint)(pCode + i + 5) + *(int *)(pCode + i + 1);
            if (target >= dwTextBase && target < dwTextEnd) {
                callTargets[numTargets++] = target;
            }
        }
    }

    /* Analyze the call pattern to identify MSG functions.
     * In SV_BuildSoundMsg, the call pattern is:
     *   MSG_StartBitWriting(buf, 6)     <- unique, called once
     *   MSG_EndBitWriting(buf)          <- unique, called once
     *   MSG_WriteBits(val, nbits)       <- called many times (most frequent)
     *   MSG_WriteBitData(data, nbits)   <- called once or twice
     *   MSG_WriteBitString(str)         <- called once
     *
     * The pattern is: A B C C C C ... D E
     * where C is most frequent (MSG_WriteBits)
     */

    if (numTargets < 4)
        goto fallback;

    /* Look for the distinctive pattern: three different targets in a row
     * where target[i] != target[i+1] and target[i+1] != target[i+2]
     * and target[i+2] == target[i+3] and target[i] != target[i+2] */
    for (i = 0; i < numTargets - 3; i++) {
        if (callTargets[i] != callTargets[i+1] &&
            callTargets[i+1] != callTargets[i+2] &&
            callTargets[i+2] == callTargets[i+3] &&
            callTargets[i] != callTargets[i+2])
        {
            if (!g_pfnMSG_StartBitWriting)
                g_pfnMSG_StartBitWriting = (void (*)(void*, int))callTargets[i];

            if (!g_pfnMSG_EndBitWriting)
                g_pfnMSG_EndBitWriting = (void (*)(void*))callTargets[i+1];

            if (!g_pfnMSG_WriteBits)
                g_pfnMSG_WriteBits = (void (*)(uint, int))callTargets[i+2];

            /* Find MSG_WriteBitData: different from WriteBits, sandwiched between WriteBits calls */
            for (j = i + 2; j < numTargets - 1; j++) {
                if (callTargets[j] != callTargets[i+2] &&
                    j > 0 && callTargets[j-1] == callTargets[i+2] &&
                    j + 1 < numTargets && callTargets[j+1] == callTargets[i+2])
                {
                    bestTarget = callTargets[j];
                    foundIdx = j;
                }
            }

            if (bestTarget != 0) {
                if (!g_pfnMSG_WriteBitData)
                    g_pfnMSG_WriteBitData = (void (*)(void*, int))bestTarget;

                /* Find MSG_WriteBitString: next non-WriteBits after WriteBitData */
                for (j = foundIdx + 1; j < numTargets; j++) {
                    if (callTargets[j] != callTargets[i+2]) {
                        if (!g_pfnMSG_WriteBitString)
                            g_pfnMSG_WriteBitString = (void (*)(const char*))callTargets[j];
                        break;
                    }
                }
            } else {
                /* Fallback: look for any non-WriteBits targets after the main block */
                bFoundSecond = 0;
                for (j = i + 2; j < numTargets; j++) {
                    if (callTargets[j] != callTargets[i+2]) {
                        if (bFoundSecond) {
                            if (!g_pfnMSG_WriteBitString)
                                g_pfnMSG_WriteBitString = (void (*)(const char*))callTargets[j];
                            break;
                        }
                        bFoundSecond = 1;
                        if (!g_pfnMSG_WriteBitData)
                            g_pfnMSG_WriteBitData = (void (*)(void*, int))callTargets[j];
                    }
                }
            }
            break;
        }
    }
    return;

fallback:
    /* If the distinctive pattern wasn't found, try to find MSG_EndBitWriting
     * by scanning backwards from where it calls MSG_StartBitWriting */
    if (g_pfnMSG_EndBitWriting != NULL) {
        uint endAddr = (uint)g_pfnMSG_EndBitWriting;
        for (i = 0; i < 0x4AB; i++) {
            if (pCode[i] == (byte)0xE8 &&
                (uint)(pCode + i + 5) + *(int *)(pCode + i + 1) == endAddr)
            {
                searchStart = 5;
                if (i < 5)
                    return;

                for (j = searchStart; j < 0x81; j++) {
                    int off = (int)i - j;
                    if (off < 0)
                        return;

                    if (pCode[off] == (byte)0xE8) {
                        uint tgt = (uint)(pCode + off + 5) + *(int *)(pCode + off + 1);
                        if (tgt >= dwTextBase && tgt < dwTextEnd && tgt != endAddr) {
                            /* Look for next non-matching call to confirm */
                            int k = off + 5;
                            while (k < (int)i) {
                                if (pCode[k] == (byte)0xE8) {
                                    uint tgt2 = (uint)(pCode + k + 5) + *(int *)(pCode + k + 1);
                                    if (tgt2 >= dwTextBase && tgt2 < dwTextEnd)
                                        break;
                                }
                                k++;
                            }
                            g_pfnMSG_StartBitWriting = (void (*)(void*, int))tgt;
                            return;
                        }
                    }
                }
                return;
            }
        }
    }
}

/*
 * DiscoverCLParseFunctions: Find client-side sound parsing functions
 * by locating the "CL_Parse_Sound: ent = %i" string and analyzing the
 * call graph.
 */
static void DiscoverCLParseFunctions(void)
{
    byte *pCode;
    uint callTargets[10];
    int numTargets;
    int i;
    uint dwDataBase, dwDataEnd;
    byte *pResult;
    uint val;

    pCode = FindFunctionByString(&g_EngineModule, &g_EngineModule,
                                 "CL_Parse_Sound: ent = %i, cl.max_edicts %i\n");
    if (pCode == NULL)
        return;

    g_pfnCL_ParseResources = pCode; /* Store for hooking later */

    memset(callTargets, 0, sizeof(callTargets));
    numTargets = CollectCallTargets(pCode, 600, &g_EngineModule, callTargets, 10);

    /* First call target = MSG_ReadBits / CL_ReadBits */
    if (numTargets > 0 && !g_pfnCL_ReadBits)
        g_pfnCL_ReadBits = (void (*)(void*))callTargets[0];

    if (numTargets > 1 && !g_pfnCL_ReadBits2)
        g_pfnCL_ReadBits2 = (void (*)(int))callTargets[1];

    if (numTargets > 2 && !g_pfnCL_ReadBitOrigin)
        g_pfnCL_ReadBitOrigin = (void (*)(void*))callTargets[2];

    if (numTargets > 3 && !g_pfnCL_ReadBitData)
        g_pfnCL_ReadBitData = (void (*)(void*))callTargets[3];

    if (numTargets > 6 && !g_pfnS_StartDynamicSound) {
        g_pfnS_StartDynamicSound = (void (*)(void))callTargets[6];
        /* Also try to find S_StartStaticSound by string */
        FindFunctionByString(&g_EngineModule, &g_EngineModule, "S_StartDynamicSound: ");
    }

    if (!g_pfnS_StartStaticSound) {
        pResult = FindFunctionByString(&g_EngineModule, &g_EngineModule, "S_StartStaticSound");
        if (pResult == NULL && numTargets > 5)
            pResult = (byte *)callTargets[5];
        g_pfnS_StartStaticSound = pResult;
    }

    /* Find msg_readcount pointer in .data section */
    dwDataBase = g_EngineModule.dwDataBase;
    dwDataEnd  = g_EngineModule.dwDataSize + dwDataBase;

    if (g_pMsg_readbuf == NULL) {
        for (i = 0; i < 50; i++) {
            if (pCode[i] == (byte)0x68) { /* PUSH imm32 */
                val = *(uint *)(pCode + i + 1);
                if (val >= dwDataBase && val < dwDataEnd) {
                    g_pMsg_readbuf = (void *)val;
                    break;
                }
            }
        }
    }

    if (!g_pMsg_readcount) {
        if (g_pfnCL_ReadBits) {
            for (i = 0; i < 64; i++) {
                if (((byte *)g_pfnCL_ReadBits)[i] == (byte)0xA1) {
                    val = *(uint *)(((byte *)g_pfnCL_ReadBits) + i + 1);
                    if (val >= dwDataBase && val < dwDataEnd) {
                        g_pMsg_readcount = (int *)val;
                        if (val != 0) goto found_readcount;
                        break;
                    }
                } else if (((byte *)g_pfnCL_ReadBits)[i] == (byte)0x8B &&
                           ((byte *)g_pfnCL_ReadBits)[i+1] == 0x0D) {
                    val = *(uint *)(((byte *)g_pfnCL_ReadBits) + i + 2);
                    if (val >= dwDataBase && val < dwDataEnd) {
                        g_pMsg_readcount = (int *)val;
                        if (val != 0) goto found_readcount;
                        break;
                    }
                }
            }
            DiagLog("[CL] WARNING: msg_readcount NOT found in MSG_StartBitReading\n");
        }
    }

found_readcount:
    /* Find cl.sound_precache base pointer */
    if (!g_pCLSoundPrecache) {
        for (i = 0; i < 400; i++) {
            if ((pCode[i] == (byte)0x8B) &&
                ((pCode[i+1] == 0x04 || pCode[i+1] == 0x14)) &&
                ((val = *(uint *)(pCode + i + 3), val >= dwDataBase && val < dwDataEnd &&
                  (val & 3) == 0)))
            {
                g_pCLSoundPrecache = (void **)val;
                if (val != 0) goto found_soundbase;
                break;
            }
        }
        DiagLog("[CL] WARNING: cl.sound_precache base NOT found -- "
                "engine sounds use Orig fallback\n");
    }

found_soundbase:
    /* Find S_FindName */
    pResult = FindFunctionByString(&g_EngineModule, &g_EngineModule, "S_FindName: NULL\n");
    if (pResult != NULL) {
        if (!g_pfnS_FindName)
            g_pfnS_FindName = (void (*)(const char*, int))pResult;

        /* Walk backwards from S_FindName to find its caller and S_LoadSound */
        if (!g_pfnS_LoadSound) {
            uint textBase = g_EngineModule.dwTextBase;
            uint textSize = g_EngineModule.dwTextSize;

            for (i = 0; i < (int)textSize - 5; i++) {
                byte *p = (byte *)(textBase + i);
                if (p[0] == (byte)0xE8) {
                    byte *tgt = p + 5 + *(int *)(p + 1);
                    if (tgt == pResult) {
                        /* Found a caller of S_FindName; look backwards for prologue */
                        int k;
                        for (k = 1; k < 0x51; k++) {
                            byte *pp = p - k;
                            if (pp < (byte *)textBase) break;
                            if (pp[0] == 0x55 && pp[1] == 0x8B && pp[2] == 0xEC) {
                                g_pfnS_LoadSound = (void (*)(int, int))pp;
                                /* Look for next call after S_FindName for S_LoadSound entry */
                                uint nextTarget;
                                int m;
                                for (m = 5; m < 200; m++) {
                                    if (p[m] == (byte)0xE8) {
                                        nextTarget = (uint)(p + m + 5) + *(int *)(p + m + 1);
                                        if (nextTarget >= textBase &&
                                            nextTarget < textBase + textSize &&
                                            nextTarget != (uint)pResult && m > 15)
                                        {
                                            g_pfnS_LoadSound = (void (*)(int, int))nextTarget;
                                            break;
                                        }
                                    }
                                }
                                if (g_pfnS_LoadSound) break;
                            }
                        }
                        if (g_pfnS_LoadSound) break;
                    }
                }
            }
        }
    }

    /* Find #GameUI_PrecachingResources handler */
    if (!g_pfnCL_ParseResources) {
        pResult = FindFunctionByString(&g_EngineModule, &g_EngineModule,
                                       "#GameUI_PrecachingResources");
        if (pResult != NULL)
            g_pfnCL_ParseResources = pResult;
    }
}

/* =========================================================================
 * FindEngineFunctions: Master function that locates all needed engine
 * functions by pattern-matching string references in the engine binary.
 * Called during LoadEngine.
 * ========================================================================= */

static void FindEngineFunctions(ModuleInfo_t *pEngModule, ModuleInfo_t *pSvModule)
{
    byte *pResult;
    int callTargets[12];
    int numTargets, i;

    /* Find PF_precache_model_I */
    g_pfnPrecacheModel = FindFunctionByStringArray(pEngModule, pEngModule,
                                                    g_szPrecacheModelPatterns, 3);

    /* Find PF_precache_sound_I */
    g_pfnPrecacheSound = FindFunctionByStringArray(pEngModule, pEngModule,
                                                    g_szPrecacheSoundPatterns, 2);

    /* Find SV_ModelIndex */
    g_pfnSV_ModelIndex = FindFunctionByStringArray(pEngModule, pEngModule,
                                                    g_szSV_ModelIndexPattern, 1);

    /* Find PF_setmodel_I via cross-reference table in PF_precache_model_I */
    if (g_pfnPrecacheModel != NULL) {
        uint dwDataBase = pEngModule->dwDataBase;
        uint dwDataEnd  = pEngModule->dwDataSize + dwDataBase;

        /* Scan the import/xref table entries near PF_precache_model_I */
        byte *p = (byte *)g_pfnPrecacheModel;
        for (i = 0; i < (int)pEngModule->dwTextSize - 12; i += 4) {
            byte *entry = (byte *)(pEngModule->dwTextBase + i);
            if (*(byte **)entry == g_pfnPrecacheModel) {
                uint setmodel_ref = *(uint *)(entry + 8);
                if (setmodel_ref >= pEngModule->dwTextBase &&
                    setmodel_ref < pEngModule->dwTextBase + pEngModule->dwTextSize)
                {
                    g_pfnPF_setmodel_I = setmodel_ref;
                    break;
                }
            }
        }
    }

    /* Find SV_BuildSoundMsg via "SV_StartSound: volume = %i" */
    pResult = FindFunctionByString(pEngModule, pEngModule, "SV_StartSound: volume = %i");
    if (pResult != NULL) {
        g_pfnSV_BuildSoundMsg = pResult;

        /* SV_LookupSoundIndex is typically at a CALL E8 just after SV_BuildSoundMsg + 0x23F */
        if (pResult[0x23F] == (byte)0xE8) {
            byte *target = pResult + 0x244 + *(int *)(pResult + 0x240);
            if (target >= (byte *)pEngModule->dwTextBase &&
                target < (byte *)(pEngModule->dwTextBase + pEngModule->dwTextSize))
            {
                g_pfnSV_LookupSoundIndex = target;
            }
        }
    }

    /* Extract sv.model_precache and sv.sound_precache from xref tables */
    g_pSvModelPrecache  = (void *)ExtractJmpTarget(g_pfnPrecacheSound);
    g_pSvSoundPrecache  = (void *)ExtractJmpTarget(g_pfnPrecacheModel);

    /* Discover network message functions */
    DiscoverNetworkFunctions(pEngModule);

    /* Find g_pfnSV_GetEntityIndex (called right before MSG_StartBitWriting in SV_BuildSoundMsg) */
    if (!g_pfnSV_GetEntityIndex && g_pfnMSG_StartBitWriting && g_pfnSV_BuildSoundMsg) {
        memset(callTargets, 0, sizeof(callTargets));
        numTargets = CollectCallTargets(g_pfnSV_BuildSoundMsg, 0x4B0,
                                        pEngModule, (uint *)callTargets, 12);
        for (i = 1; i < numTargets; i++) {
            if ((uint)callTargets[i] == (uint)g_pfnMSG_StartBitWriting) {
                g_pfnSV_GetEntityIndex = (void (*)(int))callTargets[i - 1];
                break;
            }
        }
    }

    /* Report missing functions */
    if (!g_pfnPrecacheModel)
        Con_Printf("[ClientPrecache] Could not find: %s\nEngine buildnum: %d",
                   "PF_precache_model_I", g_nEngineBuildnum);
    if (!g_pfnPrecacheSound)
        Con_Printf("[ClientPrecache] Could not find: %s\nEngine buildnum: %d",
                   "PF_precache_sound_I", g_nEngineBuildnum);
    if (!g_pfnSV_ModelIndex)
        Con_Printf("[ClientPrecache] Could not find: %s\nEngine buildnum: %d",
                   "SV_ModelIndex", g_nEngineBuildnum);
    if (!g_pfnPF_setmodel_I)
        Con_Printf("[ClientPrecache] Could not find: %s\nEngine buildnum: %d",
                   "PF_setmodel_I", g_nEngineBuildnum);
    if (!g_pfnSV_BuildSoundMsg)
        Con_Printf("[ClientPrecache] Could not find: %s\nEngine buildnum: %d",
                   "SV_BuildSoundMsg", g_nEngineBuildnum);
    if (!g_pfnSV_LookupSoundIndex)
        Con_Printf("[ClientPrecache] Could not find: %s\nEngine buildnum: %d",
                   "SV_LookupSoundIndex", g_nEngineBuildnum);
}

/* =========================================================================
 * Resource List Extension
 *
 * This section handles extending the resource list from 1280 to 5120,
 * patching the engine binary to use larger arrays and adjusted limits.
 * ========================================================================= */

static void ResourceList_Alloc(void)
{
    g_pSvResourceListEx = VirtualAlloc(NULL, EXTENDED_RES_ALLOC_SIZE,
                                        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_pClResourceListEx = VirtualAlloc(NULL, EXTENDED_RES_ALLOC_SIZE,
                                        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_pClModelPrecacheEx = VirtualAlloc(NULL, PRECACHE_ARRAY_SIZE,
                                         MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (!g_pSvResourceListEx || !g_pClResourceListEx || !g_pClModelPrecacheEx) {
        Con_Printf("[ResourceListExt] VirtualAlloc failed for extended arrays!\n");
    }

    DiagLog("[RL] ResourceList_Alloc: sv_ext=%p cl_ext=%p  (%d entries each, %d bytes each array)\n",
            g_pSvResourceListEx, g_pClResourceListEx, MAX_RESOURCES_EX, EXTENDED_RES_ALLOC_SIZE);

    DiagLog("[RL] ResourceList_Alloc: cl_model_precache_ex=%p (%d entries, %d bytes)\n",
            g_pClModelPrecacheEx, MAX_PRECACHE_EX, PRECACHE_ARRAY_SIZE);
}

/*
 * PatchResourceLimitChecks: Find CMP EAX, 0x500 patterns in the engine
 * and replace with CMP EAX, 0x1400 to extend the resource limit.
 */
static void PatchResourceLimitChecks(void)
{
    byte *pTextBase;
    uint dwTextSize;
    uint i;
    uint svResBase, clResBase;

    if (!g_pSvResourceList || !g_pClResourceList)
        return;
    if (!g_pSvResourceListEx)
        return;
    if (!g_pClResourceListEx)
        return;

    svResBase = (uint)g_pSvResourceList;
    clResBase = (uint)g_pClResourceList;

    pTextBase = (byte *)g_RLModuleInfo.dwTextBase;
    dwTextSize = g_RLModuleInfo.dwTextSize;

    /* Patch relocations: redirect resource array base references */
    if (dwTextSize > 3) {
        for (i = 0; i + 4 <= dwTextSize; i++) {
            uint val = *(uint *)(pTextBase + i);

            if (val >= svResBase && val < svResBase + RESOURCE_STRUCT_SIZE) {
                /* Reference to sv.resourcelist — redirect to extended array */
                uint newVal = (uint)g_pSvResourceListEx + (val - svResBase);
                DiagLog("[RL-PATCH] sv base+%#x at text+%05X (VA=%p) -> %08X\n",
                        val - svResBase, i, pTextBase + i, newVal);
                MH_CALL(0x34)(pTextBase + i, &newVal, 4);
            }
            else if (val >= clResBase && val < clResBase + RESOURCE_STRUCT_SIZE) {
                /* Reference to cl.resourcelist — redirect to extended array */
                uint newVal = (uint)g_pClResourceListEx + (val - clResBase);
                DiagLog("[RL-PATCH] cl base+%#x at text+%05X (VA=%p) -> %08X\n",
                        val - clResBase, i, pTextBase + i, newVal);
                MH_CALL(0x34)(pTextBase + i, &newVal, 4);
            }
        }
    }

    /* Replace CMP EAX, 0x500 with CMP EAX, 0x1400 throughout .text */
    if (dwTextSize > 4) {
        for (i = 0; i + 5 <= dwTextSize; i++) {
            if (memcmp(pTextBase + i, g_patCmpResOrig, 5) == 0) {
                MH_CALL(0x34)(pTextBase + i, g_patCmpResNew, 5);
            }
        }
    }

    /* Disable overflow check: find CMP EAX, 0x08000000; JLE; MOV pattern */
    if (dwTextSize > 0x11) {
        for (i = 0; i + 0x13 <= dwTextSize; i++) {
            if (memcmp(pTextBase + i, g_patOverflowCheck, 9) == 0 &&
                *(int *)(pTextBase + i + 0xD) == 0x08000000)
            {
                uint disable = 0xFFFFFFFF;
                MH_CALL(0x34)(pTextBase + i + 1, &disable, 4);
                MH_CALL(0x34)(pTextBase + i + 0xD, &disable, 4);
            }
        }
    }
}

/*
 * PatchModelPrecacheRelocations: Patch references to cl_model_precache
 * to use the extended array.
 */
static void PatchModelPrecacheRelocations(void)
{
    byte *pTextBase;
    uint dwTextSize;
    uint i;
    uint clModelBase, clModelEnd;
    uint clModelPrecacheExBase;
    uint newLimit = MAX_PRECACHE_EX;

    if (!g_pClModelPrecacheEx)
        return;

    pTextBase = (byte *)g_RLModuleInfo.dwTextBase;
    dwTextSize = g_RLModuleInfo.dwTextSize;
    clModelPrecacheExBase = (uint)g_RLModuleInfo.dwTextBase + 0x11FBF90; /* approximate reloc base */
    clModelEnd = clModelPrecacheExBase + 0x800;

    /* Patch relocations for model precache array pointers */
    if (dwTextSize > 3) {
        for (i = 0; i + 4 <= dwTextSize; i++) {
            uint val = *(uint *)(pTextBase + i);
            if (val >= clModelPrecacheExBase && val < clModelEnd) {
                uint newVal = (uint)g_pClModelPrecacheEx + (val - clModelPrecacheExBase);
                MH_CALL(0x34)(pTextBase + i, &newVal, 4);
            }
        }
    }

    /* Patch MOV [imm32], 0x200 => MOV [imm32], 0x1000 for limit checks */
    if (dwTextSize > 5) {
        for (i = 0; i + 6 <= dwTextSize; i++) {
            if (pTextBase[i] == 0x81 && pTextBase[i+1] == 0xFF &&
                *(int *)(pTextBase + i + 2) == 0x200)
            {
                /* Check for surrounding pattern to confirm it's a model limit */
                int j;
                for (j = 6; j < 10 && i + 5 + j <= dwTextSize; j++) {
                    byte op = pTextBase[i + j];
                    if ((op >= 0x70 && op < 0x80) || op == 0x0F) {
                        MH_CALL(0x34)(pTextBase + i + 2, &newLimit, 4);
                        break;
                    }
                }
            }

            /* Also patch CMP [mem], clModelEnd as limit */
            if (pTextBase[i] == 0x3D && *(int *)(pTextBase + i + 1) == 0x200 &&
                i + 5 <= dwTextSize)
            {
                int j;
                for (j = 5; j < 16 && i + j + 5 <= dwTextSize; j++) {
                    if (pTextBase[i + j] == (byte)0xA3 &&
                        *(int *)(pTextBase + i + j + 1) == (int)clModelEnd)
                    {
                        MH_CALL(0x34)(pTextBase + i + 1, &newLimit, 4);
                        break;
                    }
                }
            }
        }
    }
}

/*
 * PatchJumpOffsets: Extend loop bounds in resource iteration code
 * by patching conditional jump offsets.
 */
static void PatchJumpOffsets(void)
{
    byte *pTextBase;
    uint dwTextSize;
    uint i;
    int found_first = 0, found_second = 0;
    byte *pConsistencyInfo;

    if (!g_pfnSV_WriteConsistencyInfo)
        return;

    pConsistencyInfo = (byte *)g_pfnSV_WriteConsistencyInfo;
    dwTextSize = g_RLModuleInfo.dwTextSize - ((uint)pConsistencyInfo - g_RLModuleInfo.dwTextBase);

    /* Patch short JNE offsets from +5 to +8 (first) and +10 to +12 (second) */
    for (i = 0; i + 2 <= dwTextSize && i < 256; i++) {
        byte *p = pConsistencyInfo + i;

        if (p[0] == 0x6A) { /* PUSH imm8 */
            if (p[1] == 0x05 && !found_first) {
                int j;
                for (j = 2; j < 13; j++) {
                    if (p[j] == (byte)0xE8) { /* next CALL */
                        MH_CALL(0x34)(p + 1, &g_patchJmpShort8, 1);
                        found_first = 1;
                        break;
                    }
                }
            }

            if (p[0] == 0x6A && p[1] == 0x0A && !found_second) {
                int j;
                for (j = 2; j < 13; j++) {
                    if (p[j] == (byte)0xE8) {
                        MH_CALL(0x34)(p + 1, &g_patchJmpShort12, 1);
                        found_second = 1;
                        break;
                    }
                }
            }
        }

        if (found_first && found_second)
            break;
    }

    /* Patch JA/JB loop limits referencing MSG_ReadBits(9) */
    pTextBase = (byte *)g_RLModuleInfo.dwTextBase;
    dwTextSize = g_RLModuleInfo.dwTextSize;

    for (i = 0; i + 30 <= dwTextSize; i++) {
        byte *p = pTextBase + i;
        if (p[0] == 0x6A && p[1] == 0x01 &&
            p[2] == (byte)0xE8)
        {
            /* Check if target of CALL is MSG_ReadBits2 */
            if (g_pfnCL_ReadBits2 != NULL) {
                byte *callTarget = p + 7 + *(int *)(p + 3);
                if (callTarget == (byte *)g_pfnCL_ReadBits2) {
                    /* Found the loop — look for the bound check */
                    int j;
                    for (j = 3; j < 60; j++) {
                        if (p[j] == 0x6A) { /* Another PUSH imm8 */
                            byte *pp = p + j;
                            if (pp[0] == 0x6A && pp[1] == 0x05 && pp[2] == (byte)0xE8 &&
                                !found_first)
                            {
                                MH_CALL(0x34)(pp + 1, &g_patchJmpShort8, 1);
                                found_first = 1;
                            }
                            if (pp[0] == 0x6A && pp[1] == 0x0A && pp[2] == (byte)0xE8 &&
                                !found_second)
                            {
                                MH_CALL(0x34)(pp + 1, &g_patchJmpShort12, 1);
                                found_second = 1;
                            }
                        }
                        if (found_first && found_second) break;
                    }
                }
            }
        }
    }
}

/* =========================================================================
 * Hooked Engine Functions
 * ========================================================================= */

/*
 * Hooked_SV_LookupSoundIndex: Extended sound index lookup.
 * First tries the original engine lookup. If not found (returns 0),
 * searches the extended sound precache array.
 */
static int __cdecl Hooked_SV_LookupSoundIndex(byte *name)
{
    int idx;
    int i;

    idx = g_origSV_LookupSoundIndex(name);
    if (idx != 0)
        return idx;

    if (name == NULL)
        return 0;

    for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
        if (((char **)g_pSoundPrecacheEx)[i] == NULL)
            break;
        if (_stricmp(((char **)g_pSoundPrecacheEx)[i], (char *)name) == 0)
            return i;
    }

    return 0;
}

/*
 * Hooked_SV_BuildSoundMsg: Extended sound message builder.
 * For sounds in the extended range (>=512), writes a custom network
 * message using 16-bit indices instead of the original 8/9-bit encoding.
 * Falls back to original for standard indices.
 */
static int __cdecl Hooked_SV_BuildSoundMsg(int ent, int chan, byte *sample,
    int vol, float attn, uint flags, int pitch, void *origin, void *dest)
{
    int i;
    int clampedVol, clampedPitch;
    float clampedAttn;
    uint soundFlags;
    int entityIdx;
    long long fixedAttn;

    if (sample == NULL || sample[0] == '!' || sample[0] == '#')
        goto call_original;

    /* Search extended sound precache array */
    for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
        if (((char **)g_pSoundPrecacheEx)[i] == NULL)
            break;
        if (_stricmp(((char **)g_pSoundPrecacheEx)[i], (char *)sample) == 0) {
            /* Found in extended range — build custom message */
            if (!g_pfnMSG_StartBitWriting || !g_pfnMSG_EndBitWriting ||
                !g_pfnMSG_WriteBits || !g_pfnMSG_WriteBitData ||
                !g_pfnMSG_WriteBitString)
                return 0;

            /* Clamp volume (0-255) */
            clampedVol = (vol < 0) ? 0 : ((vol > 255) ? 255 : vol);

            /* Clamp attenuation (0.0 - 4.0) */
            clampedAttn = 0.0f;
            if (attn >= 0.0f)
                clampedAttn = (attn <= 4.0f) ? attn : 4.0f;

            /* Clamp pitch (0-255) */
            clampedPitch = (pitch < 0) ? 0 : ((pitch > 255) ? 255 : pitch);

            /* Build flags bitfield */
            soundFlags = flags | 1; /* SND_FL_VOLUME always set for extended */
            if (clampedVol == 255)
                soundFlags = flags; /* Default volume, no flag needed */
            if (clampedAttn != 1.0f)
                soundFlags |= 2;   /* SND_FL_ATTN */
            soundFlags |= 8;       /* SND_FL_PITCH always for extended */
            if (clampedPitch == 100)
                soundFlags &= ~8;  /* Default pitch */
            soundFlags |= 4;       /* SND_FL_LARGE_INDEX for 16-bit index */

            /* Get entity index via engine helper */
            entityIdx = 0;
            if (g_pfnSV_GetEntityIndex && ent != 0)
                entityIdx = ((int (*)(int))g_pfnSV_GetEntityIndex)(ent);

            /* Write the sound message */
            g_pfnMSG_StartBitWriting(dest, 6); /* svc_sound = 6 */
            g_pfnMSG_EndBitWriting(dest);       /* This is actually MSG_StartBitWriting */

            /* Wait, re-examining the decompiled code more carefully: */
            /* (*DAT_100243f0)(param_9, 6);    = MSG_StartBitWriting(dest, 6) */
            /* (*DAT_100243f4)(param_9);        = MSG_WriteByte(dest) ?? no */
            /* Actually: MSG_StartBitWriting sets up bit writing mode */
            ((void (*)(void*, int))g_pfnMSG_StartBitWriting)(dest, 6);
            ((void (*)(void*))g_pfnMSG_EndBitWriting)(dest); /* actually writes the svc byte */

            g_pfnMSG_WriteBits(soundFlags | 4, 9); /* 9-bit flags */
            if (soundFlags & 1)
                g_pfnMSG_WriteBits(clampedVol, 8);
            if (soundFlags & 2) {
                /* Convert attenuation to fixed-point 8-bit */
                int fixedAtt = (int)(clampedAttn * 64.0f);
                g_pfnMSG_WriteBits(fixedAtt, 8);
            }
            g_pfnMSG_WriteBits(chan, 3);        /* 3-bit channel */
            g_pfnMSG_WriteBits(entityIdx, 11);  /* 11-bit entity index */
            g_pfnMSG_WriteBits(i, 16);          /* 16-bit sound index (extended!) */
            g_pfnMSG_WriteBitData(origin, 0);   /* origin vector */
            if (soundFlags & 8)
                g_pfnMSG_WriteBits(clampedPitch, 8);
            g_pfnMSG_WriteBitString((const char *)dest); /* finalize */

            return 1;
        }
    }

call_original:
    return g_origSV_BuildSoundMsg(ent, chan, sample, vol, attn, flags, pitch, origin, dest);
}

/*
 * Hooked_CL_ParseSound: Client-side extended sound parsing.
 * Reads the custom network message format for extended sounds (index >= 512)
 * and resolves them using S_FindName/S_LoadSound.
 */
static void Hooked_CL_ParseSound(void)
{
    uint soundFlags;
    float volume, attn;
    int channel;
    int entityIdx, soundIdx;
    byte origin[12];
    int savedReadCount;
    int pitch;
    int cacheEntry;

    if (!g_pfnCL_ReadBits || !g_pfnCL_ReadBits2 ||
        !g_pfnCL_ReadBitOrigin || !g_pfnCL_ReadBitData || !g_pMsg_readbuf)
    {
        goto call_original;
    }

    /* Save msg_readcount so we can restore on fallback */
    savedReadCount = g_pMsg_readcount ? *g_pMsg_readcount : -1;

    /* Read the message */
    ((void (*)(void*))g_pfnCL_ReadBits)(g_pMsg_readbuf);
    soundFlags = ((uint (*)(int))g_pfnCL_ReadBits2)(9);

    volume = 1.0f;
    attn = 1.0f;

    if (soundFlags & 1) {
        int rawVol = ((int (*)(int))g_pfnCL_ReadBits2)(8);
        volume = (float)((double)rawVol + ((rawVol >> 31) ? 256.0 : 0.0)) / 255.0f;
    }
    if (soundFlags & 2) {
        int rawAttn = ((int (*)(int))g_pfnCL_ReadBits2)(8);
        attn = (float)((double)rawAttn + ((rawAttn >> 31) ? 256.0 : 0.0)) / 64.0f;
    }

    channel = ((int (*)(int))g_pfnCL_ReadBits2)(3);
    entityIdx = ((int (*)(int))g_pfnCL_ReadBits2)(11);

    /* Read sound index — 16-bit if SND_FL_LARGE_INDEX, else 8-bit */
    soundIdx = ((int (*)(int))g_pfnCL_ReadBits2)((soundFlags & 4) ? 16 : 8);

    ((void (*)(byte*))g_pfnCL_ReadBitOrigin)(origin);

    pitch = 100;
    if (soundFlags & 8)
        pitch = ((int (*)(int))g_pfnCL_ReadBits2)(8);

    ((void (*)(void*))g_pfnCL_ReadBitData)(g_pMsg_readbuf);

    /* Handle the sound index */
    if (soundFlags & 0x10) {
        /* Reliability flag — restore readcount and fall through to original */
        if (g_pMsg_readcount && savedReadCount >= 0)
            *g_pMsg_readcount = savedReadCount;
        goto call_original;
    }

    if (soundIdx >= 1 && soundIdx < MAX_PRECACHE_ORIG) {
        /* Standard sound index — handled by engine */
    }
    else if (soundIdx >= MAX_PRECACHE_ORIG && soundIdx < MAX_PRECACHE_EX) {
        /* Extended sound index — resolve via extended cache */
        cacheEntry = ((int *)g_pSoundCacheEx)[soundIdx];
        if (cacheEntry == 0) {
            /* Not cached yet — try to load via S_FindName */
            if (!g_pfnS_FindName || g_pSoundPrecacheEx == NULL)
                goto call_original;

            char *soundName = ((char **)g_pSoundPrecacheEx)[soundIdx];
            if (soundName == NULL)
                goto call_original;

            cacheEntry = ((int (*)(const char*, int))g_pfnS_FindName)(soundName, 0);
            if (cacheEntry == 0)
                cacheEntry = ((int (*)(const char*, int))g_pfnS_FindName)(soundName, 1);

            if (cacheEntry != 0 && g_pfnS_LoadSound)
                ((void (*)(int, int))g_pfnS_LoadSound)(cacheEntry, 0);

            ((int *)g_pSoundCacheEx)[soundIdx] = cacheEntry;
            if (cacheEntry == 0)
                goto call_original;
        }

        /* Play the sound with the resolved cache entry */
        if (channel == 6) {
            if (g_pfnS_StartStaticSound)
                ((void (*)(int, int, int, byte*, float, float, uint, int))
                    g_pfnS_StartStaticSound)(entityIdx, 6, cacheEntry, origin,
                                              volume, attn, soundFlags & ~0x1F, pitch);
        } else {
            if (g_pfnS_StartDynamicSound)
                ((void (*)(int, int, int, byte*, float, float, uint, int))
                    g_pfnS_StartDynamicSound)(entityIdx, channel, cacheEntry, origin,
                                               volume, attn, soundFlags & ~0x1F, pitch);
        }
        return;
    }

    /* Standard index — restore readcount and let original handle it */
    if (g_pMsg_readcount && savedReadCount >= 0)
        *g_pMsg_readcount = savedReadCount;

call_original:
    if (g_origCL_ParseSound)
        g_origCL_ParseSound();
}

/*
 * Hooked_PF_precache_sound_I: Extended sound precaching.
 * If the original engine array is full, stores the sound in the
 * extended array (indices 512-4095).
 */
static int __cdecl Hooked_PF_precache_sound_I(byte *name)
{
    int i, origResult;
    char *dup;

    if (name == NULL)
        return g_origPrecacheSound(NULL);

    /* Check extended array first */
    for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
        if (((char **)g_pSoundPrecacheEx)[i] == NULL)
            break;
        if (_stricmp(((char **)g_pSoundPrecacheEx)[i], (char *)name) == 0)
            return i;
    }

    /* Check if original engine array still has room */
    if (g_pSvSoundPrecache) {
        for (i = 1; i < MAX_PRECACHE_ORIG; i++) {
            if (((int *)g_pSvSoundPrecache)[i] == 0)
                goto try_original;
        }
    }

    /* Original array full — try to use original first, then overflow to extended */
    origResult = g_origPrecacheSound(name);
    if ((uint)(origResult - 1) < (MAX_PRECACHE_ORIG - 1))
        return origResult;

    /* Allocate in extended range */
    for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
        if (((char **)g_pSoundPrecacheEx)[i] == NULL)
            goto store_extended;
    }

    Con_Printf("[ClientPrecache] Sound overflow (>%d)!\nSound: %s\n", MAX_PRECACHE_EX, name);
    return -1;

try_original:
    origResult = g_origPrecacheSound(name);
    if ((uint)(origResult - 1) < (MAX_PRECACHE_ORIG - 1))
        return origResult;

    /* Overflow to extended */
    for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
        if (((char **)g_pSoundPrecacheEx)[i] == NULL)
            goto store_extended;
    }

    Con_Printf("[ClientPrecache] Sound overflow (>%d)!\nSound: %s\n", MAX_PRECACHE_EX, name);
    return -1;

store_extended:
    dup = _strdup((char *)name);
    ((char **)g_pSoundPrecacheEx)[i] = dup;
    return i;
}

/*
 * Hooked_PF_precache_model_I: Extended model precaching.
 */
static int __cdecl Hooked_PF_precache_model_I(byte *name)
{
    int i, origResult;

    if (name == NULL)
        return g_origPrecacheModel(NULL);

    /* Check extended array first */
    for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
        if (((byte **)g_pModelPrecacheEx)[i] == NULL)
            break;
        if (_stricmp((char *)((byte **)g_pModelPrecacheEx)[i], (char *)name) == 0)
            return i;
    }

    /* Check if original sv.model_precache has room */
    if (g_pSvModelPrecache) {
        for (i = 1; i < MAX_PRECACHE_ORIG; i++) {
            if (((int *)g_pSvModelPrecache)[i] == 0)
                goto try_original;
        }
    }

    /* Try original, then overflow */
    origResult = g_origPrecacheModel(name);
    if ((uint)(origResult - 1) < (MAX_PRECACHE_ORIG - 1)) {
        ((byte **)g_pModelPrecacheEx)[origResult] = name;
        return origResult;
    }

    for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
        if (((byte **)g_pModelPrecacheEx)[i] == NULL) {
            ((byte **)g_pModelPrecacheEx)[i] = name;
            return i;
        }
    }

    Con_Printf("[ClientPrecache] Model overflow (>%d)!\nModel: %s\n", MAX_PRECACHE_EX, name);
    return -1;

try_original:
    origResult = g_origPrecacheModel(name);
    if ((uint)(origResult - 1) < (MAX_PRECACHE_ORIG - 1)) {
        ((byte **)g_pModelPrecacheEx)[origResult] = name;
        return origResult;
    }

    for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
        if (((byte **)g_pModelPrecacheEx)[i] == NULL) {
            ((byte **)g_pModelPrecacheEx)[i] = name;
            return i;
        }
    }

    Con_Printf("[ClientPrecache] Model overflow (>%d)!\nModel: %s\n", MAX_PRECACHE_EX, name);
    return -1;
}

/*
 * Hooked_SV_ModelIndex: Extended model index lookup.
 */
static int __cdecl Hooked_SV_ModelIndex(byte *name)
{
    int i;

    if (name == NULL)
        return g_origSV_ModelIndex(NULL);

    /* Search extended array */
    for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
        if (((byte **)g_pModelPrecacheEx)[i] == NULL)
            break;
        if (_stricmp((char *)((byte **)g_pModelPrecacheEx)[i], (char *)name) == 0)
            return i;
    }

    return g_origSV_ModelIndex(name);
}

/*
 * Hooked_PF_setmodel_I: Extended model assignment to entity.
 * Sets entity->v.modelindex for extended model indices.
 */
static void __cdecl Hooked_PF_setmodel_I(int ent, byte *name)
{
    int i;

    if (name != NULL && ent != 0) {
        for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
            if (((byte **)g_pModelPrecacheEx)[i] == NULL)
                break;
            if (_stricmp((char *)((byte **)g_pModelPrecacheEx)[i], (char *)name) == 0) {
                /* Set entity->v.modelindex (offset 0x134 in edict_t) */
                *(int *)(ent + 0x134) = i;
                return;
            }
        }
    }

    g_origPF_setmodel_I(ent, name);
}

/*
 * EmitResource: Write a single resource_t entry to the network bitstream.
 */
static void EmitResource(resource_t *pRes)
{
    g_pfnRL_MSG_WriteBits(pRes->type, 4);
    g_pfnRL_MSG_WriteBitString((void *)pRes, 0); /* szFileName */
    g_pfnRL_MSG_WriteBits(pRes->nIndex, 12);
    g_pfnRL_MSG_WriteBits(pRes->nDownloadSize, 24);
    g_pfnRL_MSG_WriteBits(pRes->ucFlags & 3, 3);

    if (pRes->ucFlags & 4) {
        g_pfnRL_MSG_WriteBitData(pRes->rgucMD5_hash, 16);
    }

    if (memcmp(pRes->rguc_reserved, g_vecZeroOrigin, 32) != 0) {
        g_pfnRL_MSG_WriteBits(1, 1);
        g_pfnRL_MSG_WriteBitData(pRes->rguc_reserved, 32);
    } else {
        g_pfnRL_MSG_WriteBits(0, 1);
    }
}

/*
 * WriteResourceListChunk: Write a chunk of resources (up to 0xFFF per message).
 */
static int WriteResourceListChunk(void *buf, byte *pResList, int startIdx,
                                   int totalCount, char writeConsistency)
{
    int count;
    int i;

    count = totalCount - startIdx;
    if (count < 1)
        return 0;
    if (count > MAX_RESOURCE_ENTRIES)
        count = MAX_RESOURCE_ENTRIES;

    g_pfnRL_MSG_WriteByte(buf, 0x2B); /* svc_resourcelist = 43 */
    g_pfnRL_MSG_StartBitWriting(buf);
    g_pfnRL_MSG_WriteBits(count, 12);

    for (i = 0; i < count; i++) {
        /* Diagnostic logging for first, last, and every 256th entry */
        if (i == 0 || i == count - 1 || (i & 0xFF) == 0) {
            DiagLog("[RL-BLOCK] EmitResource i=%d (abs=%d) name='%.32s'\n",
                    i, i + startIdx,
                    ((resource_t *)(pResList + (i + startIdx) * RESOURCE_STRUCT_SIZE))->szFileName);
        }
        EmitResource((resource_t *)(pResList + (i + startIdx) * RESOURCE_STRUCT_SIZE));
    }

    if (writeConsistency && g_pfnSV_WriteConsistencyInfo)
        g_pfnSV_WriteConsistencyInfo(buf);

    g_pfnRL_MSG_EndBitWriting(buf);
    return count;
}

/*
 * Hooked_SV_WriteResourceList: Extended resource list writer.
 */
static void __cdecl Hooked_SV_WriteResourceList(void *buf)
{
    int totalResources = 0;
    byte *pResList;
    int serverCount;
    char *downloadUrl;

    if (g_pSvNumResources != NULL) {
        totalResources = *g_pSvNumResources;
        if (totalResources < 0)
            totalResources = 0;
        if (totalResources > MAX_RESOURCES_EX)
            totalResources = MAX_RESOURCES_EX;
    }

    DiagLog("[RL-HOOK] Enter: buf=%p total=%d sv.num_resources=%d\n",
            buf, totalResources, g_pSvNumResources ? *g_pSvNumResources : -1);

    if (!g_pfnRL_MSG_WriteByte || !g_pfnRL_MSG_WriteLong ||
        !g_pfnRL_MSG_StartBitWriting || !g_pfnRL_MSG_EndBitWriting ||
        !g_pfnRL_MSG_WriteBits || !g_pfnRL_MSG_WriteBitString ||
        !g_pfnRL_MSG_WriteBitData)
        return;

    /* Use extended resource list if available, else fall back to original */
    pResList = (byte *)g_pSvResourceList;
    if (g_pSvResourceListEx)
        pResList = (byte *)g_pSvResourceListEx;

    if (pResList == NULL)
        return;

    /* Write svc_customization header */
    g_pfnRL_MSG_WriteByte(buf, 0x2D); /* svc_customization = 45 */

    /* Write server count */
    serverCount = g_pSvServerCount ? *g_pSvServerCount : 0;
    g_pfnRL_MSG_WriteLong(buf, serverCount);
    g_pfnRL_MSG_WriteLong(buf, 0); /* reserved */

    /* Optionally write download URL (svc_resourcelocation) */
    if (g_pfnRL_MSG_WriteString && g_pSvDownloadUrl) {
        downloadUrl = (char *)*g_pSvDownloadUrl;
        if (downloadUrl != NULL && downloadUrl[0] != '\0') {
            int len = (int)strlen(downloadUrl);
            if (len < 128) {
                DiagLog("[RL-HOOK] Writing svc_resourcelocation url='%s'\n", downloadUrl);
                g_pfnRL_MSG_WriteByte(buf, 0x38); /* svc_resourcelocation = 56 */
                g_pfnRL_MSG_WriteString(buf, downloadUrl);
            }
        }
    }

    /* Write resources in chunks */
    WriteResourceListChunk(buf, pResList, 0, totalResources, 1);

    /* If more than 0xFFF, write continuation chunk */
    if (totalResources > MAX_RESOURCE_ENTRIES) {
        WriteResourceListChunk(buf, pResList, MAX_RESOURCE_ENTRIES, totalResources, 0);
    }
}

/*
 * Hooked_SV_WriteResourceList_Wrapper: cdecl wrapper called by engine.
 */
static void __cdecl Hooked_SV_WriteResourceList_Wrapper(void *buf)
{
    Hooked_SV_WriteResourceList(buf);
}

/* =========================================================================
 * Hook installation and removal
 * ========================================================================= */

static void InstallHooks(void)
{
    /* Hook PF_precache_model_I */
    if (g_pfnPrecacheModel) {
        g_hkPrecacheModel = (int)MH_CALL_RET(0x04)(
            g_pfnPrecacheModel, Hooked_PF_precache_model_I, &g_origPrecacheModel);
    }

    /* Hook PF_precache_sound_I */
    if (g_pfnPrecacheSound) {
        g_hkPrecacheSound = (int)MH_CALL_RET(0x04)(
            g_pfnPrecacheSound, Hooked_PF_precache_sound_I, &g_origPrecacheSound);
    }

    /* Hook SV_ModelIndex */
    if (g_pfnSV_ModelIndex) {
        g_hkSV_ModelIndex = (int)MH_CALL_RET(0x04)(
            g_pfnSV_ModelIndex, Hooked_SV_ModelIndex, &g_origSV_ModelIndex);
    }

    /* Hook PF_setmodel_I */
    if (g_pfnPF_setmodel_I) {
        g_hkPF_setmodel_I = (int)MH_CALL_RET(0x04)(
            (void *)g_pfnPF_setmodel_I, Hooked_PF_setmodel_I, &g_origPF_setmodel_I);
    }

    /* Hook SV_BuildSoundMsg */
    if (g_pfnSV_BuildSoundMsg) {
        g_hkSV_BuildSoundMsg = (int)MH_CALL_RET(0x04)(
            g_pfnSV_BuildSoundMsg, Hooked_SV_BuildSoundMsg, &g_origSV_BuildSoundMsg);
    }

    /* Hook SV_LookupSoundIndex */
    if (g_pfnSV_LookupSoundIndex) {
        g_hkSV_LookupSoundIndex = (int)MH_CALL_RET(0x04)(
            g_pfnSV_LookupSoundIndex, Hooked_SV_LookupSoundIndex, &g_origSV_LookupSoundIndex);
    }
}

static void InstallResourceListHooks(void)
{
    /* Install resource list extension patches */
    PatchResourceLimitChecks();
    PatchModelPrecacheRelocations();
    PatchJumpOffsets();

    /* Hook SV_WriteResourceList if we found all needed functions */
    if (g_pfnSV_WriteResourceList &&
        g_pfnRL_MSG_WriteBits && g_pfnRL_MSG_WriteBitString && g_pfnRL_MSG_WriteBitData &&
        g_pfnSV_WriteConsistencyInfo)
    {
        g_hkSV_WriteResourceList = (int)MH_CALL_RET(0x04)(
            g_pfnSV_WriteResourceList, Hooked_SV_WriteResourceList_Wrapper,
            &g_origSV_WriteResourceList);
        DiagLog("[RL] Hooks installed: SV_WriteResourceList=%s\n",
                g_hkSV_WriteResourceList ? "OK" : "FAILED");
    }
}

static void UninstallAllHooks(void)
{
    if (g_hkPrecacheModel)     { MH_CALL(0x00)(g_hkPrecacheModel);     g_hkPrecacheModel = 0; }
    if (g_hkPrecacheSound)     { MH_CALL(0x00)(g_hkPrecacheSound);     g_hkPrecacheSound = 0; }
    if (g_hkSV_ModelIndex)     { MH_CALL(0x00)(g_hkSV_ModelIndex);     g_hkSV_ModelIndex = 0; }
    if (g_hkPF_setmodel_I)    { MH_CALL(0x00)(g_hkPF_setmodel_I);    g_hkPF_setmodel_I = 0; }
    if (g_hkSV_BuildSoundMsg)  { MH_CALL(0x00)(g_hkSV_BuildSoundMsg);  g_hkSV_BuildSoundMsg = 0; }
    if (g_hkSV_LookupSoundIndex) { MH_CALL(0x00)(g_hkSV_LookupSoundIndex); g_hkSV_LookupSoundIndex = 0; }
    if (g_hkSV_WriteResourceList) { MH_CALL(0x00)(g_hkSV_WriteResourceList); g_hkSV_WriteResourceList = 0; }
}

/* =========================================================================
 * Array allocation and cleanup
 * ========================================================================= */

static void AllocateExtendedArrays(void)
{
    g_pModelPrecacheEx   = (void **)calloc(MAX_PRECACHE_EX, sizeof(void *));
    g_pModelStringPoolEx = (void **)calloc(MAX_PRECACHE_EX, sizeof(void *));
    g_pResourceFlagsEx   = (byte *)calloc(MAX_PRECACHE_EX, sizeof(byte));
    g_pSoundPrecacheEx   = (void **)calloc(MAX_PRECACHE_EX, sizeof(void *));
    g_pResourceTypeEx    = (void **)calloc(0x1FFF, sizeof(short));
    g_pModelHashEx       = (void **)calloc(MAX_PRECACHE_EX, sizeof(void *));
    g_pSoundCacheEx      = (void **)calloc(MAX_PRECACHE_EX, sizeof(void *));

    if (!g_pModelPrecacheEx || !g_pModelStringPoolEx || !g_pResourceFlagsEx ||
        !g_pSoundPrecacheEx || !g_pResourceTypeEx || !g_pModelHashEx || !g_pSoundCacheEx)
    {
        Con_Printf("[ClientPrecache] Allocation failed!\n");
    }

    ResourceList_Alloc();
}

static void FreeExtendedArrays(void)
{
    int i;

    /* Free CL_Parse_Sound hook */
    if (g_hkCL_ParseSound) {
        MH_CALL(0x00)(g_hkCL_ParseSound);
        g_hkCL_ParseSound = 0;
    }
    if (g_hkCL_ParseResources) {
        MH_CALL(0x00)(g_hkCL_ParseResources);
        g_hkCL_ParseResources = 0;
    }

    /* Zero out sound cache */
    if (g_pSoundCacheEx)
        memset(g_pSoundCacheEx, 0, PRECACHE_ARRAY_SIZE);

    /* Free strdup'd sound names in extended range */
    if (g_pSoundPrecacheEx) {
        for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
            if (((char **)g_pSoundPrecacheEx)[i] != NULL) {
                free(((char **)g_pSoundPrecacheEx)[i]);
                ((char **)g_pSoundPrecacheEx)[i] = NULL;
            }
        }
    }

    /* Free allocated arrays */
    if (g_pModelPrecacheEx)   { free(g_pModelPrecacheEx);   g_pModelPrecacheEx = NULL; }
    if (g_pModelStringPoolEx) { free(g_pModelStringPoolEx); g_pModelStringPoolEx = NULL; }
    if (g_pResourceFlagsEx)   { free(g_pResourceFlagsEx);   g_pResourceFlagsEx = NULL; }
    if (g_pSoundPrecacheEx)   { free(g_pSoundPrecacheEx);   g_pSoundPrecacheEx = NULL; }
    if (g_pResourceTypeEx)    { free(g_pResourceTypeEx);    g_pResourceTypeEx = NULL; }
    if (g_pSoundCacheEx)      { free(g_pSoundCacheEx);      g_pSoundCacheEx = NULL; }
    if (g_pModelHashEx)       { free(g_pModelHashEx);       g_pModelHashEx = NULL; }
    if (g_pSvResourceListEx)  { free(g_pSvResourceListEx);  g_pSvResourceListEx = NULL; }
    if (g_pClResourceListEx)  { free(g_pClResourceListEx);  g_pClResourceListEx = NULL; }
    if (g_pClModelPrecacheEx) { free(g_pClModelPrecacheEx); g_pClModelPrecacheEx = NULL; }
}

/*
 * ClearExtendedArrays: Called on map change / new map to reset
 * all extended precache data for the new level.
 */
static void ClearExtendedArrays(void)
{
    int i;

    if (g_pModelPrecacheEx)
        memset(g_pModelPrecacheEx, 0, PRECACHE_ARRAY_SIZE);

    if (g_pModelStringPoolEx)
        memset(g_pModelStringPoolEx, 0, PRECACHE_ARRAY_SIZE);

    if (g_pResourceFlagsEx)
        memset(g_pResourceFlagsEx, 0, MAX_PRECACHE_EX);

    /* Free strdup'd sound names */
    if (g_pSoundPrecacheEx) {
        for (i = MAX_PRECACHE_ORIG; i < MAX_PRECACHE_EX; i++) {
            if (((char **)g_pSoundPrecacheEx)[i] != NULL) {
                free(((char **)g_pSoundPrecacheEx)[i]);
                ((char **)g_pSoundPrecacheEx)[i] = NULL;
            }
        }
    }

    if (g_pResourceTypeEx)
        memset(g_pResourceTypeEx, 0, 0x1FFF * 2);

    if (g_pSoundCacheEx)
        memset(g_pSoundCacheEx, 0, PRECACHE_ARRAY_SIZE);

    /* Clear VirtualAlloc'd resource arrays */
    if (g_pSvResourceListEx)
        memset(g_pSvResourceListEx, 0, EXTENDED_RES_ALLOC_SIZE);

    if (g_pClResourceListEx)
        memset(g_pClResourceListEx, 0, EXTENDED_RES_ALLOC_SIZE);

    if (g_pClModelPrecacheEx)
        memset(g_pClModelPrecacheEx, 0, PRECACHE_ARRAY_SIZE);
}

/* =========================================================================
 * MetaHook Plugin Interface Implementation
 * ========================================================================= */

/*
 * Plugin_Init: Called by MetaHook when the plugin is loaded.
 * Receives the MetaHook API pointer for hooking and memory access.
 */
static void Plugin_Init(MetaHookAPI_t pAPI)
{
    g_pMetaHookAPI = pAPI;
    AllocateExtendedArrays();
}

/*
 * Plugin_Shutdown: Called when the plugin is unloaded.
 * Removes all hooks and frees all allocated memory.
 */
static void Plugin_Shutdown(void)
{
    UninstallAllHooks();
    FreeExtendedArrays();
}

/*
 * Plugin_LoadEngine: Called after the engine DLL is loaded.
 * Retrieves engine module information, finds engine functions,
 * and installs inline hooks.
 */
static void Plugin_LoadEngine(uint *pEngfuncs)
{
    /* Copy engine function table */
    memcpy(g_EngineCallbacks, pEngfuncs, 0x218);

    /* Get engine module info */
    MH_CALL(0x58)(); /* Initialize video mode / engine state */
    g_nEngineBuildnum = MH_CALL_RET(0x40)();

    g_EngineModule.dwModuleBase = MH_CALL_RET(0x20)();
    g_EngineModule.dwModuleSize = MH_CALL_RET(0x24)();

    g_EngineModule.dwTextBase = MH_CALL_RET(0x64)(
        g_EngineModule.dwModuleBase, ".text", &g_EngineModule.dwTextSize);
    g_EngineModule.dwDataBase = MH_CALL_RET(0x64)(
        g_EngineModule.dwModuleBase, ".data", &g_EngineModule.dwDataSize);
    g_EngineModule.dwRdataBase = MH_CALL_RET(0x64)(
        g_EngineModule.dwModuleBase, ".rdata", &g_EngineModule.dwRdataSize);

    /* Get client module info (if available) */
    g_ClientModule.dwModuleBase = MH_CALL_RET(0x124)();
    g_ClientModule.dwModuleSize = MH_CALL_RET(0x128)();
    if (g_ClientModule.dwModuleBase) {
        g_ClientModule.dwTextBase = MH_CALL_RET(0x64)(
            g_ClientModule.dwModuleBase, ".text", &g_ClientModule.dwTextSize);
        g_ClientModule.dwDataBase = MH_CALL_RET(0x64)(
            g_ClientModule.dwModuleBase, ".data", &g_ClientModule.dwDataSize);
        g_ClientModule.dwRdataBase = MH_CALL_RET(0x64)(
            g_ClientModule.dwModuleBase, ".rdata", &g_ClientModule.dwRdataSize);
    }

    /* Find engine functions and install hooks */
    FindEngineFunctions(&g_EngineModule, &g_EngineModule);
    InstallHooks();
}

/*
 * Plugin_LoadClient: Called after client.dll is loaded.
 * Gets server module info, discovers client-side parse functions,
 * and installs CL_Parse_Sound/CL_ParseResources hooks.
 */
static void Plugin_LoadClient(uint *pExportFuncs)
{
    /* Copy client export function table */
    memcpy(g_ClientCallbacks, pExportFuncs, 0xAC);

    /* Get server (game) DLL module info */
    g_ServerModule.dwModuleBase = MH_CALL_RET(0x78)();
    g_ServerModule.dwModuleSize = MH_CALL_RET(0x7C)();

    g_ServerModule.dwTextBase = MH_CALL_RET(0x64)(
        g_ServerModule.dwModuleBase, ".text", &g_ServerModule.dwTextSize);
    g_ServerModule.dwDataBase = MH_CALL_RET(0x64)(
        g_ServerModule.dwModuleBase, ".data", &g_ServerModule.dwDataSize);
    g_ServerModule.dwRdataBase = MH_CALL_RET(0x64)(
        g_ServerModule.dwModuleBase, ".rdata", &g_ServerModule.dwRdataSize);

    /* Get server DLL module (different from hw server) */
    uint svDllBase = MH_CALL_RET(0x12C)();
    uint svDllSize = MH_CALL_RET(0x130)();
    if (svDllBase) {
        /* Store additional module info if needed */
    }

    /* Overwrite some client export function pointers (MetaHook pattern) */
    /* These allow the plugin to intercept client callbacks */
    /* pExportFuncs[0] is typically HUD_Init, etc. */

    /* Discover client-side functions */
    DiscoverCLParseFunctions();

    /* If network funcs still missing, try again with the engine module */
    if (!g_pfnMSG_StartBitWriting || !g_pfnMSG_WriteBits ||
        !g_pfnMSG_WriteBitData || !g_pfnMSG_WriteBitString)
    {
        DiscoverNetworkFunctions(&g_EngineModule);
    }

    /* Find SV_GetEntityIndex if still missing */
    if (!g_pfnSV_GetEntityIndex && g_pfnMSG_StartBitWriting && g_pfnSV_BuildSoundMsg) {
        uint callTargets[12] = {0};
        int n = CollectCallTargets(g_pfnSV_BuildSoundMsg, 0x4B0,
                                   &g_EngineModule, callTargets, 12);
        for (int i = 1; i < n; i++) {
            if (callTargets[i] == (uint)g_pfnMSG_StartBitWriting) {
                g_pfnSV_GetEntityIndex = (void (*)(int))callTargets[i-1];
                break;
            }
        }
    }

    /* Hook CL_Parse_Sound for extended sound playback on client */
    if (g_pfnCL_ParseResources) {
        g_hkCL_ParseSound = (int)MH_CALL_RET(0x04)(
            g_pfnCL_ParseResources, Hooked_CL_ParseSound, &g_origCL_ParseSound);
    }

    /* Hook #GameUI_PrecachingResources handler */
    if (g_pfnCL_ParseResources) {
        g_hkCL_ParseResources = (int)MH_CALL_RET(0x04)(
            g_pfnCL_ParseResources, Hooked_CL_ParseSound, &g_origCL_ParseResources);
    }

    /* Find resource list functions and install RL hooks */
    FindEngineFunctions(&g_EngineModule, &g_ServerModule);
    InstallResourceListHooks();
}

/*
 * Plugin_ExitGame: Called when the game exits. (No-op in this plugin)
 */
static void Plugin_ExitGame(int iResult)
{
    /* Nothing to do */
}

/*
 * Plugin_GetVersion: Returns the build date string.
 */
static const char *Plugin_GetVersion(void)
{
    return g_szBuildDate;
}

/* =========================================================================
 * IBaseInterface / CreateInterface implementation
 * ========================================================================= */

/* Plugin class vtable */
typedef struct {
    void   *(*Destroy)(void *self, byte flags);
    void    (*Init)(MetaHookAPI_t pAPI);
    void    (*Shutdown)(void);
    void    (*LoadEngine)(uint *pEngfuncs);
    void    (*LoadClient)(uint *pExportFuncs);
    void    (*ExitGame)(int iResult);
} IPluginsVtbl;

typedef struct {
    IPluginsVtbl *lpVtbl;
} IPlugins;

/* Forward declarations */
static void *PluginDestroy(void *self, byte flags);

static IPluginsVtbl g_PluginVtbl = {
    PluginDestroy,
    Plugin_Init,
    Plugin_Shutdown,
    Plugin_LoadEngine,
    Plugin_LoadClient,
    Plugin_ExitGame,
};

static IPlugins g_PluginInstance = { &g_PluginVtbl };

static void *PluginDestroy(void *self, byte flags)
{
    /* Reset vtable */
    ((IPlugins *)self)->lpVtbl = &g_PluginVtbl;

    if (flags & 1) {
        /* Caller wants us freed — but we're static, so no-op */
    }
    return self;
}

static void *PluginFactory(void)
{
    return &g_PluginInstance;
}

/* Interface registration node */
static InterfaceReg_t g_InterfaceReg = {
    (CreateInterfaceFn)PluginFactory,
    PLUGIN_INTERFACE_NAME,
    NULL
};

/* =========================================================================
 * DLL Exports
 * ========================================================================= */

/*
 * CreateInterface: Standard Source/GoldSrc interface factory.
 * Walks the interface registration linked list to find and instantiate
 * the requested interface.
 */
__declspec(dllexport)
void *__cdecl CreateInterface(const char *pName, int *pReturnCode)
{
    InterfaceReg_t *pReg;

    for (pReg = g_pInterfaceList; pReg != NULL; pReg = pReg->m_pNext) {
        if (strcmp(pReg->m_pName, pName) == 0) {
            if (pReturnCode)
                *pReturnCode = 0; /* IFACE_OK */
            return pReg->m_CreateFn(pName, NULL);
        }
    }

    if (pReturnCode)
        *pReturnCode = 1; /* IFACE_FAILED */
    return NULL;
}

/* =========================================================================
 * DLL Entry Point
 * ========================================================================= */

BOOL APIENTRY DllMain(HINSTANCE hModule, DWORD dwReason, LPVOID lpReserved)
{
    if (dwReason == DLL_PROCESS_ATTACH) {
        /* Register our interface */
        g_InterfaceReg.m_pNext = g_pInterfaceList;
        g_pInterfaceList = &g_InterfaceReg;
    }
    return TRUE;
}
