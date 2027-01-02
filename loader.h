/*
 * Author   : Vladislav Khudash
 * Source   : https://github.com/vk-candpython/peldr/blob/main/loader.h
 * Compiler : MinGW-w64
 * Platform : x86_64 Windows (PE32+)
 * Summary  : Core configuration header, custom NT structures, and basic utilities.
*/


#ifndef PELDR_X86_64_H
#define PELDR_X86_64_H


/*************************************
 *     BUILD-TIME FEATURE CONFIG     *
 *************************************/


#define USING_ANTI_VM/*==========>*/0
#define USING_ANTI_DEBUG/*=======>*/0
#define USING_ERASE_PE_HEADERS/*=>*/0


/************************************
 *     COMPILATION REQUIREMENTS     *
 ************************************/


/* Compiler: MinGW-w64 only, C only. */

#if (!defined(__MINGW64__))
    #error "peldr: MinGW-w64 compiler is required."
#endif

#if (defined(__cplusplus))
    #error "peldr: C++ compiler is not supported."
#endif


/* Language: C11+, GNU extensions. */

#if (!defined(__STDC_VERSION__) || (__STDC_VERSION__ < 201112L))
    #error "peldr: C11 or higher is required (-std=gnu11)."
#endif

#if (defined(__STRICT_ANSI__))
    #error "peldr: GNU extensions are required (-std=gnu11)."
#endif


/* Target: x86_64 Windows, little-endian. */

#if (!defined(__x86_64__) || !defined(_WIN64))
    #error "peldr: x86_64 Windows is required."
#endif

#if (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__))
    #error "peldr: little-endian byte order is required."
#endif


/********************
 *     INCLUDES     *
 ********************/


#include <winternl.h> // Windows definitions
#include <ntstatus.h> // NT status codes


/******************************
 *     BASIC DECLARATIONS     *
 ******************************/


typedef struct {
    UINT64 Magic;       // Overlay magic signature
    UINT32 OverlaySize; // Total overlay size (header + key + payload)
    UINT32 Checksum;    // FNV-1a checksum of unpacked payload
    UINT32 PayloadSize; // Unpacked payload size
    UINT32 KeySize;     // Encryption key size
} PELDR_OVERLAY_HEADER;

#define PELDR_OVERLAY_MAGIC 0x0072646C00657000ULL // "\0pe\0ldr\0" (LE)


#define RLE_MAX_RUN 127 // Maximum encoded run length
#define RLE_FLG_RUN 128 // High-bit marker for run blocks

#define FNV_1A_SEED32  0x811C9DC5U // Base seed for streaming checksum
#define FNV_1A_PRIME32 0x01000193U // Prime multiplier

/* UTF-16LE ASCII lower case bit mask */
#define ASCII16_LOWCASE_MASK64 0x0020002000200020ULL


#define ALIGN_STACK_SIZE   16     // Stack alignment (ABI)
#define L1_CACHE_LINE_SIZE 64     // L1 cache line size (on x86_64)
#define MEM_PAGE_SIZE      0x1000 // Standard memory page size

#define MAX_PATH_LEN 512 // Maximum length of a full file path
#define MAX_NAME_LEN 128 // Maximum length of a module name

#define NT_CUR_THREAD  ((HANDLE)((LONG_PTR)-2)) // Current thread pseudo-handle
#define NT_CUR_PROCESS ((HANDLE)((LONG_PTR)-1)) // Current process pseudo-handle


/* Mask for section memory access permissions
   (Execute, Read, Write) */
#define SEC_PROT_MASK \
    (IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_MEM_READ|IMAGE_SCN_MEM_WRITE)

/* Section protection index
   (bits 29-31 of Characteristics) */

#define SEC_PROT_NONE 0
#define SEC_PROT_X    1
#define SEC_PROT_R    2
#define SEC_PROT_RX   3
#define SEC_PROT_RW   6
#define SEC_PROT_RWX  7


#if (USING_ANTI_DEBUG)
    /* Enable memory protection trap,
       The first page is reserved as a guard page
       before the mapped image */
    #define PAGE_GUARD_SIZE MEM_PAGE_SIZE

    /* NT Virtual Memory allocation flags */
    #define NT_ALLOC_FLG \
        (MEM_COMMIT|MEM_RESERVE|MEM_TOP_DOWN)
#else
    /* Disable memory protection trap */
    #define PAGE_GUARD_SIZE 0

    /* NT Virtual Memory allocation flags */
    #define NT_ALLOC_FLG \
        (MEM_COMMIT|MEM_RESERVE)
#endif /* USING_ANTI_DEBUG */


/*****************************
 *     ALIASES & HELPERS     *
 *****************************/


/* Compiler attribute wrapper helper */
#define DEC_ATTR(...) \
    __attribute__((__VA_ARGS__))

/* Compiler builtin shortcut */
#define BUILTIN_FUNC(name) \
    __builtin_##name

/* Compile-time assertion */
#define ASSERT_(expr, str8) \
    _Static_assert(expr, str8)


/* Assembly block shorthand */
#define DEC_ASM \
    asm volatile

/* Function declaration helper */
#define DEC_FUNC(type) \
    static inline DEC_ATTR(always_inline) type


/* Stack buffer alignment helper */
#define DEC_ALIGN_BUF \
    DEC_ATTR(aligned(ALIGN_STACK_SIZE))


/* Const-qualified pointer helper
   (const data and const pointer) */
#define CONST_PTR(type) \
    const type *const

/* Restrict-qualified pointer helper
   (guarantees no memory aliasing) */
#define RESTR_PTR(type) \
    type *restrict


/* Extract a struct field in compile-time contexts */
#define EXTRACT_STRUCT(type, field) \
    (((type*)0)->field)


/* Calculate static array element count
   (fails to compile on pointers) */
#define ARRAY_SIZE(arr) (                                       \
    (sizeof(arr) / sizeof((arr)[0])) +                          \
                                                                \
    sizeof(struct {INT8 : -(!!BUILTIN_FUNC(types_compatible_p)( \
        typeof(arr), typeof(&(arr)[0])));                       \
    })                                                          \
)


/* Safe integer minimum and maximum value helpers */

#define INTEGER_CMP_(sign, a, b) ({    \
    typeof(a) ivA__ = (a);             \
    typeof(b) ivB__ = (b);             \
                                       \
    (ivA__ sign ivB__)? ivA__ : ivB__; \
})

#define MIN(a, b) INTEGER_CMP_(<, a, b)
#define MAX(a, b) INTEGER_CMP_(>, a, b)



/* Inform compiler that this code path is never reached */
#define UNREACHABLE_() BUILTIN_FUNC(unreachable)()


/* Prefetch cache line: rw = 0 (read) / 1 (write);
                        locality = 0..3 (3 = high) */
#define PREFETCH_(addr, rw, locality) \
    BUILTIN_FUNC(prefetch)((const VOID*)(addr), (rw), (locality))


/* Branch prediction hints for compiler optimization */

#define UNLIKELY_(x) ((BOOLEAN)BUILTIN_FUNC(expect)(!!(x), FALSE)) // Cold path
#define LIKELY_(x)   ((BOOLEAN)BUILTIN_FUNC(expect)(!!(x), TRUE )) // Hot path


/* Check for NTSTATUS failure */
#define NT_FAIL(status) \
    UNLIKELY_((NTSTATUS)(status) < STATUS_SUCCESS)


/* Optimized branch control macros */

#define IF_LIKE(expr)     if (LIKELY_(expr))
#define IF_UNLIKE(expr)   if (UNLIKELY_(expr))
#define IF_NTFAIL(status) if (NT_FAIL(status))

/* Branch if data directory RVA is zero */
#define IFNO_DATA_DIR(pDir) \
    IF_UNLIKE ((pDir)->VirtualAddress == 0)


/* Optimized loop control macros */

#define WHILE_LIKE(cond) \
    while (LIKELY_(cond))

#define FOR_LIKE(init, cond, post) \
    for (init;  LIKELY_(cond);  post)



/* Initialize OBJECT_ATTRIBUTES with case‑insensitive access */
#define DEC_OBJATTR_CASE_INSENSITIVE(pPath) {              \
    .Length                   = sizeof(OBJECT_ATTRIBUTES), \
    .RootDirectory            = NULL,                      \
    .ObjectName               = (pPath),                   \
    .Attributes               = OBJ_CASE_INSENSITIVE,      \
    .SecurityDescriptor       = NULL,                      \
    .SecurityQualityOfService = NULL                       \
}


/*********************
 *     UTILITIES     *
 *********************/


/* Case‑folding mask for a single character */
#define CHAR_CASEFOLD_MASK8(chr) \
    (((BYTE)((chr) - 'A') <= (BYTE)('Z' - 'A')) << 5)


/* Streaming 32-bit checksum step */
#define FNV_1A_STEP32(hsh, val) do { \
    (hsh) ^= (UINT32)(val);          \
    (hsh) *= FNV_1A_PRIME32;         \
} while (0)


/* Convert null-terminated ASCII/BYTE string
   to UTF-16LE WCHAR string */
#define CONVERT_BYTE_TO_WCHAR(dst, src) do { \
    PWCHAR      bwDst__ = (dst);             \
    const BYTE *bwSrc__ = (src);             \
                                             \
    do { *bwDst__++ = (WCHAR)*bwSrc__;       \
    } WHILE_LIKE (*bwSrc__++);               \
} while (0)



/* Convert RVA to typed pointer */
#define RVA(type, base, addr) \
    ((type)((ULONG_PTR)(base) + (ULONG_PTR)(addr)))


/* Extract e_lfanew from DOS header */
#define DOS_LFANEW(base) \
    (((PIMAGE_DOS_HEADER)(base))->e_lfanew)

/* Resolve enclosing struct pointer from a field address */
#define MN_CONTAINING_RECORD(addr, type, field) \
    ((type*)((ULONG_PTR)(addr) - (ULONG_PTR)(&EXTRACT_STRUCT(type, field))))

/* Pointer to first section header after optional header */
#define MN_IMAGE_FIRST_SECTION(hdrNt) RVA(   \
    PIMAGE_SECTION_HEADER,                   \
    &(hdrNt)->OptionalHeader,                \
    (hdrNt)->FileHeader.SizeOfOptionalHeader \
)


/* Check if base relocations are stripped from the PE image */
#define IMAGE_NO_RELOC(hdrFl) \
    (!!((hdrFl)->Characteristics & IMAGE_FILE_RELOCS_STRIPPED))

/* Check if the PE image is a DLL */
#define IMAGE_IS_DLL(hdrFl) \
    (!!((hdrFl)->Characteristics & IMAGE_FILE_DLL))


/* True if relocation entry requests
   64-bit absolute fixup */
#define RELOC_IS_DIR64(ent) \
    (((ent) >> 12) == IMAGE_REL_BASED_DIR64)

/* Get intra‑page offset from relocation entry */
#define RELOC_BLOCK_OFFSET(ent) \
    ((ent) & 0x0FFF)


/* Extracts PE section protection index
   from Characteristics (bits 29–31) */
#define SEC_PROT_IDX(attr) \
    (((attr) & SEC_PROT_MASK) >> 29)



/* Get current process PEB pointer */
#define GET_PEB64_PTR() ({                              \
    ULONG_PTR pbPtr__;                                  \
    DEC_ASM ("movq %%gs:0x60, %0\n\t" : "=r"(pbPtr__)); \
    pbPtr__;                                            \
})


/* Copy memory block (ERMSB) */
#define REP_MOVSB(dst, src, sz) ({      \
    PVOID       rmDst__ = (dst);        \
    const VOID *rmSrc__ = (src);        \
    SIZE_T      rmSz__  = (sz);         \
                                        \
    DEC_ASM ("rep movsb\n\t"            \
        : "+D"(rmDst__), "+S"(rmSrc__), \
          "+c"(rmSz__)                  \
        : : "memory"                    \
    );                                  \
})

/* Fill memory with zeros (ERMSB) */
#define REP_STOSB_ZEROS(dst, sz) ({   \
    PVOID  rsDst__ = (dst);           \
    SIZE_T rsSz__  = (sz);            \
    BYTE   rsVal__ = 0;               \
                                      \
    DEC_ASM ("rep stosb\n\t"          \
        : "+D"(rsDst__), "+c"(rsSz__) \
        : "a"(rsVal__)                \
        : "memory"                    \
    );                                \
})


/* Rotate 8-bit value right by n bits */
#define ROTR8(val, n) ({             \
    BYTE rtVal__ = (val);            \
    BYTE rtN__   = (n);              \
                                     \
    DEC_ASM ("rorb %b1, %b0\n\t"     \
        : "+q"(rtVal__) : "c"(rtN__) \
        : "cc"                       \
    );                               \
                                     \
    rtVal__;                         \
})



/* DLL entry point signature */
typedef BOOL (WINAPI *DllMain_t)(
    HINSTANCE hinstDLL,
    DWORD     fdwReason,
    LPVOID    lpvReserved
);

/* Invoke DLL entry point */
#define CALL_ENTRY_DLL(addr, img) \
    (((DllMain_t)(addr))((HINSTANCE)(img), DLL_PROCESS_ATTACH, NULL))


#if (USING_ANTI_VM || USING_ANTI_DEBUG)
/* Non-aligned pointer upon detection.
   Shifts ptr by (0/1); 1 => #GP on movaps */
#define AVD_CHECK_(ptr, res) do {      \
    (ptr) += (BOOLEAN)(!!(res));       \
                                       \
    DEC_ASM ("movaps %%xmm0, (%0)\n\t" \
        : : "r"(ptr) : "memory");      \
} while (0)
#endif /* USING_ANTI_VM, USING_ANTI_DEBUG */


/*******************************
 *     ANTI-VM DEFINITIONS     *
 *******************************/
#if (USING_ANTI_VM)

/* CPUID-based hypervisor detection */
#define AVM_STAGE_CPUID 1

/* PCI vendor ID scan via registry enumeration */
#define AVM_STAGE_PCIVEN 2


/* Stage: CPUID definitions */

/* Return hypervisor present bit */
#define CPUID_HYPERVISOR() ({                               \
    BOOLEAN cpHV__;                                         \
                                                            \
    DEC_ASM (                                               \
        "movl $1, %%eax\n\t" /* 1. leaf 1: proc info     */ \
        "cpuid\n\t"          /* 2. fills EAX/EBX/ECX/EDX */ \
        "btl $31, %%ecx\n\t" /* 3. CF = ECX.31           */ \
                                                            \
        : "=@ccc"(cpHV__)                                   \
        : : "cc", "rax", "rbx", "rcx", "rdx"                \
    );                                                      \
                                                            \
    cpHV__;                                                 \
})


/* Stage: PCIVEN definitions */

/* Stack initializer for PCI registry path,
   Packed as Little-endian UINT64 (WCHAR):
L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Enum\\PCI" */
#define PCI_INIT_REG_PATH(pBuf) do {                     \
    volatile UINT64 *rpPtr__ = (PUINT64)(pBuf);          \
                                                         \
    *rpPtr__++ = 0x006700650052005CULL; /* \  R  e  g */ \
    *rpPtr__++ = 0x0072007400730069ULL; /* i  s  t  r */ \
    *rpPtr__++ = 0x0061004D005C0079ULL; /* y  \  M  a */ \
    *rpPtr__++ = 0x006E006900680063ULL; /* c  h  i  n */ \
    *rpPtr__++ = 0x00590053005C0065ULL; /* e  \  S  Y */ \
    *rpPtr__++ = 0x004D004500540053ULL; /* S  T  E  M */ \
    *rpPtr__++ = 0x007200750043005CULL; /* \  C  u  r */ \
    *rpPtr__++ = 0x0074006E00650072ULL; /* r  e  n  t */ \
    *rpPtr__++ = 0x0074006E006F0043ULL; /* C  o  n  t */ \
    *rpPtr__++ = 0x0053006C006F0072ULL; /* r  o  l  S */ \
    *rpPtr__++ = 0x0045005C00740065ULL; /* e  t  \  E */ \
    *rpPtr__++ = 0x005C006D0075006EULL; /* n  u  m  \ */ \
    *rpPtr__   = 0x0000004900430050ULL; /* P  C  I \0 */ \
} while (0)

#define PCI_REG_PATH_LEN       52 // Length including null-terminator (WCHARs)
#define PCI_REG_CHARS_PATH_LEN 51 // Length excluding null-terminator (WCHARs)


/* Minimum byte size of a PCI vendor ID substring L"VEN_XXXX&" */
#define PCI_ID_MIN_SZ 18

/* WCHAR offset to the vendor ID part (skips L"VEN_" = 4 WCHARs) */
#define PCI_SIG_OFFSET_CHARS 4


/* PCI vendor IDs packed as Little-endian UINT64 (WCHAR) */

/* Desktop / local hypervisors */

#define PCI_VENID_VBOX      0x0065006500300038ULL // L"80ee" Oracle Corporation (VirtualBox)
#define PCI_VENID_VMWARE    0x0064006100350031ULL // L"15ad" VMware, Inc.
#define PCI_VENID_PARALLELS 0x0038006200610031ULL // L"1ab8" Parallels International GmbH

/* KVM / QEMU stack */

#define PCI_VENID_QEMU      0x0034006600610031ULL // L"1af4" Red Hat (QEMU VirtIO)
#define PCI_VENID_QEMU_BRG  0x0036003300620031ULL // L"1b36" Red Hat (QEMU PCI Bridge)

/* Server / cloud hypervisors */

#define PCI_VENID_HYPER_V   0x0034003100340031ULL // L"1414" Microsoft Corporation (Hyper-V)
#define PCI_VENID_XEN       0x0033003500380035ULL // L"5853" XenSource, Inc.

#endif /* USING_ANTI_VM */


/**********************************
 *     ANTI-DEBUG DEFINITIONS     *
 **********************************/
#if (USING_ANTI_DEBUG)

/* Pre-API check of the PEB */
#define ADB_STAGE_PREAPI 1

/* Verification via Native API */
#define ADB_STAGE_NTAPI 2

/* Memory protection trap setup for the mapped image */
#define ADB_STAGE_GUARD 3

#endif /* USING_ANTI_DEBUG */


/***********************************
 *     NTDLL PARSING CONSTANTS     *
 ***********************************/


/* Size of L"ntdll.dll" in bytes */
#define NTDLL_NAME_SZ 18

/* Little-endian UINT64 (WCHAR) for L"ntdl" */
#define NTDLL_NAME_HASH 0x006C00640074006EULL


/*********************************************
 *     PRECOMPUTED NTDLL FUNCTION HASHES     *
 *********************************************/


/*
 * Script for generating hashes:
 * https://github.com/vk-candpython/peldr/blob/main/hash.py
*/


#define HASH_STR_SEED32 1993U


#define HASH_NtTerminateThread         0x5B727A7CU
#define HASH_NtClose                   0x98FDEA49U

#define HASH_NtAllocateVirtualMemory   0x34F08840U
#define HASH_NtProtectVirtualMemory    0xD4210E8CU
#define HASH_NtFreeVirtualMemory       0x80EF4D11U

#define HASH_NtQueryInformationProcess 0x4AAEEB8CU

#define HASH_NtOpenFile                0x77F8F075U
#define HASH_NtReadFile                0x8ED84F11U
#define HASH_NtQueryInformationFile    0xDE09D22FU

#if (USING_ANTI_VM)
#define HASH_NtOpenKey                 0x7F770326U
#define HASH_NtEnumerateKey            0xCE8F062AU
#endif /* USING_ANTI_VM */

#define HASH_RtlAddFunctionTable       0x2BB97A56U
#define HASH_LdrLoadDll                0x2140CC9DU
#define HASH_LdrGetProcedureAddress    0xD39545C6U


/**********************************
 *     INTERNAL NT STRUCTURES     *
 **********************************/


typedef struct {
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     Reserved1; // InMemoryOrderLinks
    LIST_ENTRY     Reserved2; // InInitializationOrderLinks
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING Reserved3; // FullDllName
    UNICODE_STRING BaseDllName;
} MN_LDR_DATA_TABLE_ENTRY, *PMN_LDR_DATA_TABLE_ENTRY;

typedef struct {
    ULONG      Reserved1; // Length
    BOOLEAN    Reserved2; // Initialized
    HANDLE     Reserved3; // SsHandle
    LIST_ENTRY InLoadOrderModuleList;
} MN_PEB_LDR_DATA, *PMN_PEB_LDR_DATA;

typedef struct {
    BOOLEAN          Reserved1[2]; // InheritedAddressSpace, ReadImageFileExecOptions
    BOOLEAN          BeingDebugged;
    BOOLEAN          Reserved2;    // BitField
    HANDLE           Reserved3;    // Mutant
    PVOID            ImageBaseAddress;
    PMN_PEB_LDR_DATA Ldr;
} MN_PEB, *PMN_PEB;


#if (USING_ANTI_VM)
typedef struct {
    LARGE_INTEGER Reserved1; // LastWriteTime
    ULONG         Reserved2; // TitleIndex
    ULONG         NameLength;
    WCHAR         Name[1];
} MN_KEY_BASIC_INFORMATION, *PMN_KEY_BASIC_INFORMATION;

typedef enum {
    MN_KeyBasicInformation
} MN_KEY_INFORMATION_CLASS;
#endif /* USING_ANTI_VM */


/*************************************
 *     NTDLL FUNCTION PROTOTYPES     *
 *************************************/


typedef NTSTATUS (NTAPI *NtTerminateThread_t)(
    HANDLE   ThreadHandle,
    NTSTATUS ExitStatus
);
#define SysNtTerminateThread NT_TABSLOT_API_(NtTerminateThread)

typedef NTSTATUS (NTAPI *NtClose_t)(
    HANDLE Handle
);
#define SysNtClose NT_TABSLOT_API_(NtClose)


typedef NTSTATUS (NTAPI *NtAllocateVirtualMemory_t)(
    HANDLE    ProcessHandle,
    PVOID    *BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T   RegionSize,
    ULONG     AllocationType,
    ULONG     PageProtection
);
#define SysNtAllocateVirtualMemory NT_TABSLOT_API_(NtAllocateVirtualMemory)

typedef NTSTATUS (NTAPI *NtProtectVirtualMemory_t)(
    HANDLE  ProcessHandle,
    PVOID  *BaseAddress,
    PSIZE_T RegionSize,
    ULONG   NewProtection,
    PULONG  OldProtection
);
#define SysNtProtectVirtualMemory NT_TABSLOT_API_(NtProtectVirtualMemory)

typedef NTSTATUS (NTAPI *NtFreeVirtualMemory_t)(
    HANDLE  ProcessHandle,
    PVOID  *BaseAddress,
    PSIZE_T RegionSize,
    ULONG   FreeType
);
#define SysNtFreeVirtualMemory NT_TABSLOT_API_(NtFreeVirtualMemory)


typedef NTSTATUS (NTAPI *NtQueryInformationProcess_t)(
    HANDLE           ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID            ProcessInformation,
    ULONG            ProcessInformationLength,
    PULONG           ReturnLength
);
#define SysNtQueryInformationProcess NT_TABSLOT_API_(NtQueryInformationProcess)


typedef NTSTATUS (NTAPI *NtOpenFile_t)(
    PHANDLE                  FileHandle,
    ACCESS_MASK              DesiredAccess,
    const OBJECT_ATTRIBUTES *ObjectAttributes,
    PIO_STATUS_BLOCK         IoStatusBlock,
    ULONG                    ShareAccess,
    ULONG                    OpenOptions
);
#define SysNtOpenFile NT_TABSLOT_API_(NtOpenFile)

typedef NTSTATUS (NTAPI *NtReadFile_t)(
    HANDLE           FileHandle,
    HANDLE           Event,
    PIO_APC_ROUTINE  ApcRoutine,
    PVOID            ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock,
    PVOID            Buffer,
    ULONG            Length,
    PLARGE_INTEGER   ByteOffset,
    PULONG           Key
);
#define SysNtReadFile NT_TABSLOT_API_(NtReadFile)

typedef NTSTATUS (NTAPI *NtQueryInformationFile_t)(
    HANDLE                 FileHandle,
    PIO_STATUS_BLOCK       IoStatusBlock,
    PVOID                  FileInformation,
    ULONG                  Length,
    FILE_INFORMATION_CLASS FileInformationClass
);
#define SysNtQueryInformationFile NT_TABSLOT_API_(NtQueryInformationFile)


#if (USING_ANTI_VM)
typedef NTSTATUS (NTAPI *NtOpenKey_t)(
    PHANDLE            KeyHandle,
    ACCESS_MASK        DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes
);
#define SysNtOpenKey NT_TABSLOT_API_(NtOpenKey)

typedef NTSTATUS (NTAPI *NtEnumerateKey_t)(
    HANDLE                   KeyHandle,
    ULONG                    Index,
    MN_KEY_INFORMATION_CLASS KeyInformationClass,
    PVOID                    KeyInformation,
    ULONG                    Length,
    PULONG                   ResultLength
);
#define SysNtEnumerateKey NT_TABSLOT_API_(NtEnumerateKey)
#endif /* USING_ANTI_VM */


/* RtlAddFunctionTable, LdrLoadDll, LdrGetProcedureAddress:
   user-mode ntdll routines (no SSN / not direct syscall) */

typedef BOOLEAN (NTAPI *RtlAddFunctionTable_t)(
    PRUNTIME_FUNCTION FunctionTable,
    ULONG             EntryCount,
    ULONG64           BaseAddress
);
#define UserRtlAddFunctionTable NT_TABSLOT_API_(RtlAddFunctionTable)

typedef NTSTATUS (NTAPI *LdrLoadDll_t)(
    PCWSTR           DllPath,
    PULONG           DllCharacteristics,
    PCUNICODE_STRING DllName,
    PVOID           *DllHandle
);
#define UserLdrLoadDll NT_TABSLOT_API_(LdrLoadDll)

typedef NTSTATUS (NTAPI *LdrGetProcedureAddress_t)(
    PVOID         DllHandle,
    PCANSI_STRING ProcedureName,
    ULONG         ProcedureNumber,
    PVOID        *ProcedureAddress
);
#define UserLdrGetProcedureAddress NT_TABSLOT_API_(LdrGetProcedureAddress)


/************************************
 *     NTDLL BASIC DECLARATIONS     *
 ************************************/


#if (USING_ANTI_VM)
    #define NT_LIST_FUNC_VM_(X)                \
        X(NtOpenKey,      HASH_NtOpenKey     ) \
        X(NtEnumerateKey, HASH_NtEnumerateKey)
#else
    #define NT_LIST_FUNC_VM_(X)
#endif /* USING_ANTI_VM */

#define NT_LIST_FUNC_SYSCALL_(X)                                 \
    X(NtTerminateThread,         HASH_NtTerminateThread        ) \
    X(NtClose,                   HASH_NtClose                  ) \
                                                                 \
    X(NtAllocateVirtualMemory,   HASH_NtAllocateVirtualMemory  ) \
    X(NtProtectVirtualMemory,    HASH_NtProtectVirtualMemory   ) \
    X(NtFreeVirtualMemory,       HASH_NtFreeVirtualMemory      ) \
                                                                 \
    X(NtQueryInformationProcess, HASH_NtQueryInformationProcess) \
                                                                 \
    X(NtOpenFile,                HASH_NtOpenFile               ) \
    X(NtReadFile,                HASH_NtReadFile               ) \
    X(NtQueryInformationFile,    HASH_NtQueryInformationFile   ) \
                                                                 \
    NT_LIST_FUNC_VM_(X)                                          \

#define NT_LIST_FUNC_USER_(X)                              \
    X(RtlAddFunctionTable,    HASH_RtlAddFunctionTable   ) \
    X(LdrLoadDll,             HASH_LdrLoadDll            ) \
    X(LdrGetProcedureAddress, HASH_LdrGetProcedureAddress)


/* Master NTDLL export list (X-macro): one X(name, hash)
   expands to table fields, hash array, and pointer array */
#define NT_LIST_FUNC_API(X)  \
    NT_LIST_FUNC_SYSCALL_(X) \
    NT_LIST_FUNC_USER_(X)



/* Resolved NTDLL function pointer table */
typedef struct {
    #define NT_FIELD_API_FUNC_(name, _) name##_t name;
        NT_LIST_FUNC_API(NT_FIELD_API_FUNC_)
    #undef NT_FIELD_API_FUNC_
} NT_API_TABLE;


/* NTDLL function table for API hashing (SoA) */
typedef struct {
    CONST_PTR(UINT32) Hash;
    PVOID *const     *Func;
} NT_PFUNC_TABLE;

#define NT_PFUNC_PREFETCH_AHEAD 4 // Export-name prefetch lookahead



/* Global NTDLL dispatch table instance */
static NT_API_TABLE g_NtTabApi__;

/* Resolved NTDLL slot accessor in the dispatch table */
#define NT_TABSLOT_API_(name) g_NtTabApi__.name


#endif /* PELDR_X86_64_H */
