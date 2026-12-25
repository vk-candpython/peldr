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


#define USING_DIRECT_SYSCALL   1
#define USING_ANTI_VM          1
#define USING_ANTI_DEBUG       1
#define USING_ERASE_PE_HEADERS 1




/************************************
 *     COMPILATION REQUIREMENTS     *
 ************************************/


/* Compiler: MinGW-w64 only, C only */

#if (!defined(__MINGW64__))
    #error "peldr: MinGW-w64 compiler is required."
#endif

#if (defined(__cplusplus))
    #error "peldr: C++ compiler is not supported."
#endif


/* Language: C11+, GNU extensions */

#if (!defined(__STDC_VERSION__) || (__STDC_VERSION__ < 201112L))
    #error "peldr: C11 or higher is required (-std=gnu11)."
#endif

#if (defined(__STRICT_ANSI__))
    #error "peldr: GNU extensions are required (-std=gnu11)."
#endif


/* Target: x86_64 Windows, little-endian */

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




/*********************************
 *     CONSTANT-DECLARATIONS     *
 *********************************/


#define DAT_KEY_SZ sizeof(BYTE)   // Size of key size field (BYTE)
#define DAT_LEN_SZ sizeof(UINT32) // Size of length fields (UINT32)

#define RLE_MAX_RUN 127 // Maximum encoded run length
#define RLE_FLG_RUN 128 // High-bit marker for run blocks

/* UTF-16LE ASCII lower case bit mask */
#define ASCII_LOWCASE_MASK64 0x0020002000200020ULL


#define ALIGN_STACK_SIZE   16     // Stack alignment (ABI)
#define L1_CACHE_LINE_SIZE 64     // L1 cache line size (on x86_64)
#define MP_PAGE_SIZE       0x1000 // Standard memory page size

#define MAX_PATH_LEN 1024 // Maximum length of a full file path
#define MAX_NAME_LEN 128  // Maximum length of a module name

/* Current process pseudo-handle */
#define NT_CUR_PROCESS ((HANDLE)((LONG_PTR)-1))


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


/* Base address of structure KUSER_SHARED_DATA */
#define VA_KUSER_SHARED_DATA 0x7FFE0000ULL

/* KUSER_SHARED_DATA::InterruptTime */
#define VA_KUSER_INTERRUPT_TIME \
    (VA_KUSER_SHARED_DATA + 0x0008ULL)


#if (USING_ANTI_DEBUG)
    /* KUSER_SHARED_DATA::KdDebuggerEnabled */
    #define VA_KUSER_KD_DEBUGGER_ENABLED \
        (VA_KUSER_SHARED_DATA + 0x02D4ULL)

    /* Enable memory protection trap,
       The first page is reserved as a guard page
       before the mapped image */
    #define PAGE_GUARD_SIZE MP_PAGE_SIZE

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
#define ASSERT_(expr, msg) \
    _Static_assert(expr, msg)


/* Assembly block shorthand */
#define DEC_ASM \
    asm volatile

/* Function declaration helper */
#define DEC_FUNC(TYPE) \
    static inline DEC_ATTR(always_inline) TYPE


/* Calculate static array element count */
#define ARRAY_SIZE(arr) \
    (sizeof((arr)) / sizeof(*(arr)))

/* Stack buffer alignment helper */
#define DEC_ALIGN_BUF \
    DEC_ATTR(aligned(ALIGN_STACK_SIZE))


/* Const-qualified pointer helper
   (const data and const pointer) */
#define CONST_PTR(TYPE) \
    const TYPE *const

/* Restrict-qualified pointer helper
   (guarantees no memory aliasing) */
#define RESTR_PTR(TYPE) \
    TYPE *restrict



/* Safe integer minimum and maximum value helpers */

#define INTEGER_CMP_(sign, a, b) ({    \
    typeof((a)) ivA__ = (a);           \
    typeof((b)) ivB__ = (b);           \
                                       \
    (ivA__ sign ivB__)? ivA__ : ivB__; \
})


#define MIN(a, b) INTEGER_CMP_(<, a, b)
#define MAX(a, b) INTEGER_CMP_(>, a, b)



/* Trap instruction (ud2 on x86_64 — illegal instruction) */
#define ILLINSTRUCT_() BUILTIN_FUNC(trap)()

/* Inform compiler that this code path is never reached */
#define UNREACHABLE_() BUILTIN_FUNC(unreachable)()


/* Prefetch cache line: rw = 0 (read) / 1 (write);
                        locality = 0..3 (3 = high) */
#define PREFETCH_(addr, rw, locality) \
    BUILTIN_FUNC(prefetch)((const VOID*)(addr), (rw), (locality))


/* Branch prediction hints for compiler optimization */

#define UNLIKELY_(x) ((BOOLEAN)BUILTIN_FUNC(expect)(!!(x), 0L)) // Cold path
#define LIKELY_(x)   ((BOOLEAN)BUILTIN_FUNC(expect)(!!(x), 1L)) // Hot path


/* Check for NTSTATUS failure */
#define NT_FAIL(status) \
    UNLIKELY_((NTSTATUS)(status) < STATUS_SUCCESS)


/* Optimized branch control macros */

#define IF_LIKE(expr)     if (LIKELY_(expr))
#define IF_UNLIKE(expr)   if (UNLIKELY_(expr))
#define IF_NTFAIL(status) if (NT_FAIL(status))


/* Optimized loop control macros */

#define WHILE_LIKE(expr) \
    while (LIKELY_(expr))

#define FOR_LIKE(init, cond, post) \
    for (init; LIKELY_(cond); post)



/* Initialize OBJECT_ATTRIBUTES with case‑insensitive access */
#define DEC_OBJATTR_CASE_INSENSITIVE(pPath) {              \
    .Length                   = sizeof(OBJECT_ATTRIBUTES), \
    .RootDirectory            = NULL,                      \
    .ObjectName               = (pPath),                   \
    .Attributes               = OBJ_CASE_INSENSITIVE,      \
    .SecurityDescriptor       = NULL,                      \
    .SecurityQualityOfService = NULL                       \
}




/******************************
 *     PE-IMAGE UTILITIES     *
 ******************************/


/* Convert null-terminated ASCII/BYTE string
   to UTF-16LE WCHAR string */
#define CONVERT_BYTE_TO_WCHAR(dst, src) do {                \
    PWCHAR      bwDst__ = (dst);                            \
    const BYTE *bwSrc__ = (src);                            \
                                                            \
    WHILE_LIKE (*bwSrc__) *bwDst__++ = (WCHAR)(*bwSrc__++); \
    *bwDst__ = L'\0';                                       \
} while (0)


/* Case‑folding mask for a single character */
#define CHAR_CASEFOLD_MASK8(chr) \
    (((BYTE)((chr) - 'A') <= (BYTE)('Z' - 'A')) << 5)



/* Convert RVA to typed pointer */
#define RVA(TYPE, base, addr) \
    ((TYPE)((PBYTE)(base) + (ULONG_PTR)(addr)))


/* Extract e_lfanew from DOS header */
#define DOS_LFANEW(base) \
    (((PIMAGE_DOS_HEADER)(base))->e_lfanew)


/* Number of relocation entries in a block */
#define RELOC_ENTRY_COUNT(rel) \
    (((rel)->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD))

/* True if relocation entry requests
   64-bit absolute fixup */
#define RELOC_IS_DIR64(entry) \
    (((entry) >> 12) == IMAGE_REL_BASED_DIR64)

/* Get intra‑page offset from relocation entry */
#define RELOC_BLOCK_OFFSET(entry) \
    ((entry) & 0x0FFF)


/* Extracts PE section protection index
   from Characteristics (bits 29–31) */
#define SEC_PROT_IDX(attr) \
    (((attr) & SEC_PROT_MASK) >> 29)


/* Check if base relocations are stripped from the PE image */
#define IMAGE_NO_RELOC(hdFl) \
    (!!((hdFl)->Characteristics & IMAGE_FILE_RELOCS_STRIPPED))

/* Check if the PE image is a DLL */
#define IMAGE_IS_DLL(hdFl) \
    (!!((hdFl)->Characteristics & IMAGE_FILE_DLL))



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
typedef BOOL (WINAPI *DllMain)(
    HINSTANCE hinstDLL,
    DWORD     fdwReason,
    LPVOID    lpvReserved
);


/* Transfer control to loaded executable
   (MS x64 ABI, never returns) */
#define JMP_ENTRY_EXE(addr) DEC_ASM (                              \
    "andq $-16, %%rsp\n\t" /* 1. align rsp to 16                */ \
    "subq $40,  %%rsp\n\t" /* 2. 32 shadow + 8 => RSP % 16 == 8 */ \
    "jmpq *%0\n\t"         /* 3. jump to entry point            */ \
                                                                   \
    : : "r"((addr))                                                \
    : "cc"                                                         \
)

/* Invoke DLL entry point */
#define CALL_ENTRY_DLL(addr, img) \
    (((DllMain)(addr))((HINSTANCE)(img), DLL_PROCESS_ATTACH, NULL))


#if (USING_ANTI_VM || USING_ANTI_DEBUG)
/* Misalign ptr on detection (0/1); movaps → #GP */
#define AVD_CHECK_(ptr, res) do {           \
    (ptr) += (BOOLEAN)(!!(res));            \
                                            \
    DEC_ASM ("movaps %%xmm0, (%0)\n\t"      \
        : : "r"((ptr)) : "memory", "xmm0"); \
} while (0)
#endif /* USING_ANTI_VM, USING_ANTI_DEBUG */




/*******************************
 *     ANTI-VM DEFINITIONS     *
 *******************************/
#if (USING_ANTI_VM)

/* CPUID-based hypervisor detection */
#define AVM_STAGE_CPUID 1

/* ACPI vendor OEM scan via registry enumeration */
#define AVM_STAGE_ACPIOEM 2

/* PCI vendor ID scan via registry enumeration */
#define AVM_STAGE_PCIVEN 3



/* Stage: CPUID definitions */

/* Return hypervisor present bit */
#define CPUID_HYPERVISOR() ({                               \
    BOOLEAN chHV__;                                         \
                                                            \
    DEC_ASM (                                               \
        "movl $1, %%eax\n\t" /* 1. leaf 1: proc info     */ \
        "cpuid\n\t"          /* 2. fills EAX/EBX/ECX/EDX */ \
        "btl $31, %%ecx\n\t" /* 3. CF = ECX.31           */ \
                                                            \
        : "=@ccc"(chHV__)                                   \
        : : "cc", "rax", "rbx", "rcx", "rdx"                \
    );                                                      \
                                                            \
    chHV__;                                                 \
})



/* Stage: ACPIOEM definitions */

/* Stack initializer for ACPI table DSDT registry path,
   Packed as Little-endian UINT64 (WCHAR):
L"\\Registry\\Machine\\HARDWARE\\ACPI\\DSDT" */
#define ACPI_INIT_REG_PATH(pBuf) do {                    \
    volatile UINT64 *raPtr__ = (PUINT64)(pBuf);          \
                                                         \
    *raPtr__++ = 0x006700650052005CULL; /* \  R  e  g */ \
    *raPtr__++ = 0x0072007400730069ULL; /* i  s  t  r */ \
    *raPtr__++ = 0x0061004D005C0079ULL; /* y  \  M  a */ \
    *raPtr__++ = 0x006E006900680063ULL; /* c  h  i  n */ \
    *raPtr__++ = 0x00410048005C0065ULL; /* e  \  H  A */ \
    *raPtr__++ = 0x0041005700440052ULL; /* R  D  W  A */ \
    *raPtr__++ = 0x0041005C00450052ULL; /* R  E  \  A */ \
    *raPtr__++ = 0x005C004900500043ULL; /* C  P  I  \ */ \
    *raPtr__++ = 0x0054004400530044ULL; /* D  S  D  T */ \
    *raPtr__   = 0x0000000000000000ULL; /* \0   ...   */ \
} while (0)

#define ACPI_REG_PATH_LEN       40 // Length including null-terminator (WCHARs)
#define ACPI_REG_CHARS_PATH_LEN 36 // Length excluding null-terminator (WCHARs)


/* Minimum byte size of a ACPI OEM */
#define ACPI_ID_MIN_SZ sizeof(UINT64)


/* ACPI OEMs packed as Little-endian UINT64 (WCHAR) */

#define ACPI_OEM_VBOX      0x0078006F00620076ULL // "vbox"
#define ACPI_OEM_VMWARE    0x00610077006D0076ULL // "vmwa" ("VMWARE")
#define ACPI_OEM_QEMU      0x0075006D00650071ULL // "qemu"
#define ACPI_OEM_BOCHS     0x00680063006F0062ULL // "boch" ("BOCHS")
#define ACPI_OEM_PTLTD     0x0074006C00740070ULL // "ptlt" ("PTLTD")
#define ACPI_OEM_BHYVE     0x0076007900680062ULL // "bhyv" ("BHYVE")
#define ACPI_OEM_VRTUAL    0x0075007400720076ULL // "vrtu" ("VRTUAL")
#define ACPI_OEM_PRLS      0x0073006C00720070ULL // "prls"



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


/* Minimum byte size of
   a PCI vendor ID substring L"VEN_XXXX&" */
#define PCI_ID_MIN_SZ 18

/* WCHAR offset to the vendor ID part
   (skips L"VEN_" = 4 WCHARs) */
#define PCI_SIG_OFFSET_CHARS 4


/* PCI vendor IDs packed as Little-endian UINT64 (WCHAR) */

#define PCI_VENID_VBOX      0x0065006500300038ULL // L"80ee"
#define PCI_VENID_VMWARE    0x0064006100350031ULL // L"15ad"
#define PCI_VENID_QEMU      0x0034006600610031ULL // L"1af4"
#define PCI_VENID_QEMU_BRG  0x0036003300620031ULL // L"1b36"
#define PCI_VENID_QEMU_VGA  0x0034003300320031ULL // L"1234"
#define PCI_VENID_XEN       0x0033003500380035ULL // L"5853"
#define PCI_VENID_HYPER_V   0x0034003100340031ULL // L"1414"
#define PCI_VENID_PARALLELS 0x0038006200610031ULL // L"1ab8"

#endif /* USING_ANTI_VM */




/**********************************
 *     ANTI-DEBUG DEFINITIONS     *
 **********************************/
#if (USING_ANTI_DEBUG)

/* Pre-API check of the KUSER_SHARED_DATA and PEB */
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


#define HASH_STR_SEED 1993U


#define HASH_NtTerminateProcess        0x596F6B0DU
#define HASH_NtClose                   0x98FDEA49U

#define HASH_NtAllocateVirtualMemory   0x34F08840U
#define HASH_NtProtectVirtualMemory    0xD4210E8CU
#define HASH_NtFreeVirtualMemory       0x80EF4D11U

#if (USING_ANTI_VM)
#define HASH_NtOpenKey                 0x7F770326U
#define HASH_NtEnumerateKey            0xCE8F062AU
#endif /* USING_ANTI_VM */

#define HASH_NtOpenFile                0x77F8F075U
#define HASH_NtReadFile                0x8ED84F11U
#define HASH_NtQueryInformationFile    0xDE09D22FU

#define HASH_NtQueryInformationProcess 0x4AAEEB8CU

#define HASH_LdrLoadDll                0x2140CC9DU
#define HASH_LdrGetProcedureAddress    0xD39545C6U
#define HASH_RtlAddFunctionTable       0x2BB97A56U



/* Export-name prefetch lookahead */
#define NT_PFUNC_PREFETCH_AHEAD 4

/* NTDLL function table for API hashing (SoA) */
typedef struct {
    const BYTE       Size;
    CONST_PTR(DWORD) Hash;
    PVOID *const    *Func;
} NT_PFUNC_TABLE;




/**********************************
 *     INTERNAL NT STRUCTURES     *
 **********************************/


typedef struct {
    LIST_ENTRY     Reserved1; // InLoadOrderLinks
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     Reserved2; // InInitializationOrderLinks
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING Reserved3; // FullDllName
    UNICODE_STRING BaseDllName;
} MN_LDR_DATA_TABLE_ENTRY, *PMN_LDR_DATA_TABLE_ENTRY;


typedef struct {
    ULONG Reserved1[3]; // MaximumLength, Length, Flags
    ULONG DebugFlags;
} MN_RTL_USER_PROCESS_PARAMETERS, *PMN_RTL_USER_PROCESS_PARAMETERS;

typedef struct {
    BOOLEAN                         Reserved1[2]; // InheritedAddressSpace, ReadImageFileExecOptions
    BOOLEAN                         BeingDebugged;
    BOOLEAN                         Reserved2;    // BitField
    HANDLE                          Reserved3;    // Mutant
    PVOID                           ImageBaseAddress;
    PPEB_LDR_DATA                   Ldr;
    PMN_RTL_USER_PROCESS_PARAMETERS ProcessParameters;
} MN_PEB, *PMN_PEB;


#if (USING_ANTI_VM)
typedef struct {
    LARGE_INTEGER Reserved1; // LastWriteTime
    ULONG         Reserved2; // TitleIndex
    ULONG         NameLength;
    WCHAR         Name[1];
} KEY_BASIC_INFORMATION, *PKEY_BASIC_INFORMATION;

typedef enum {
    KeyBasicInformation
} KEY_INFORMATION_CLASS;
#endif /* USING_ANTI_VM */




/*************************************
 *     NTDLL FUNCTION PROTOTYPES     *
 *************************************/


typedef NTSTATUS (NTAPI *NtTerminateProcess_t)(
    HANDLE   ProcessHandle,
    NTSTATUS ExitStatus
);

typedef NTSTATUS (NTAPI *NtClose_t)(
    HANDLE Handle
);


typedef NTSTATUS (NTAPI *NtAllocateVirtualMemory_t)(
    HANDLE    ProcessHandle,
    PVOID    *BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T   RegionSize,
    ULONG     AllocationType,
    ULONG     PageProtection
);

typedef NTSTATUS (NTAPI *NtProtectVirtualMemory_t)(
    HANDLE  ProcessHandle,
    PVOID  *BaseAddress,
    PSIZE_T RegionSize,
    ULONG   NewProtection,
    PULONG  OldProtection
);

typedef NTSTATUS (NTAPI *NtFreeVirtualMemory_t)(
    HANDLE  ProcessHandle,
    PVOID  *BaseAddress,
    PSIZE_T RegionSize,
    ULONG   FreeType
);


#if (USING_ANTI_VM)
typedef NTSTATUS (NTAPI *NtOpenKey_t)(
    PHANDLE            KeyHandle,
    ACCESS_MASK        DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes
);

typedef NTSTATUS (NTAPI *NtEnumerateKey_t)(
    HANDLE                KeyHandle,
    ULONG                 Index,
    KEY_INFORMATION_CLASS KeyInformationClass,
    PVOID                 KeyInformation,
    ULONG                 Length,
    PULONG                ResultLength
);
#endif /* USING_ANTI_VM */


typedef NTSTATUS (NTAPI *NtOpenFile_t)(
    PHANDLE                  FileHandle,
    ACCESS_MASK              DesiredAccess,
    const OBJECT_ATTRIBUTES *ObjectAttributes,
    PIO_STATUS_BLOCK         IoStatusBlock,
    ULONG                    ShareAccess,
    ULONG                    OpenOptions
);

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

typedef NTSTATUS (NTAPI *NtQueryInformationFile_t)(
    HANDLE                 FileHandle,
    PIO_STATUS_BLOCK       IoStatusBlock,
    PVOID                  FileInformation,
    ULONG                  Length,
    FILE_INFORMATION_CLASS FileInformationClass
);


typedef NTSTATUS (NTAPI *NtQueryInformationProcess_t)(
    HANDLE           ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID            ProcessInformation,
    ULONG            ProcessInformationLength,
    PULONG           ReturnLength
);


/* LdrLoadDll, LdrGetProcedureAddress, RtlAddFunctionTable:
   user-mode ntdll routines (no SSN / not direct syscall) */

typedef NTSTATUS (NTAPI *LdrLoadDll_t)(
    PCWSTR           DllPath,
    PULONG           DllCharacteristics,
    PCUNICODE_STRING DllName,
    PVOID           *DllHandle
);

typedef NTSTATUS (NTAPI *LdrGetProcedureAddress_t)(
    PVOID         DllHandle,
    PCANSI_STRING ProcedureName,
    ULONG         ProcedureNumber,
    PVOID        *ProcedureAddress
);

typedef BOOLEAN (NTAPI *RtlAddFunctionTable_t)(
    PRUNTIME_FUNCTION FunctionTable,
    ULONG             EntryCount,
    ULONG64           BaseAddress
);




/************************************
 *     SYSTEM CALL DECLARATIONS     *
 ************************************/
#if (USING_DIRECT_SYSCALL)

/* ========== CONSTANTS ========== */

/* Invalid System Service Number */
#define SSN_INVALID ((DWORD)-1)

/* Canonical Nt* stub prolog: 4C 8B D1 B8
   (mov r10, rcx ; mov eax, imm32)
   Packed as Little-endian */
#define NTDLL_SYSCALL_STUB_PROLOG ((UINT32)0xB8D18B4C)


/* ========== HELPERS ========== */

/* Pin variable to a specific register */
#define REG_VAR_(TYPE, reg, val) \
    register TYPE reg asm(#reg) = (TYPE)(val)

/* Materialize stack argument as pointer-sized value */
#define STK_VAR_(name, val) \
    ULONG_PTR name = (ULONG_PTR)(val)

/* Store asm input operand into stack frame at offset */
#define STK_STORE_(var, offset) \
    "movq %["#var"], "#offset"(%%rsp)\n\t"


/* ========== STUB ========== */

#define SYSCALL64_STUB_(number, prolog, epilog, ...) ({ \
    REG_VAR_(DWORD, eax, number);                       \
                                                        \
    DEC_ASM (                                           \
        prolog                                          \
        "syscall\n\t"                                   \
        epilog                                          \
                                                        \
        : "+a"(eax)                                     \
        : __VA_ARGS__                                   \
        : "memory", "cc", "rcx", "r11"                  \
    );                                                  \
                                                        \
    (NTSTATUS)eax;                                      \
})


/* ========== ENTRY POINTS ========== */

#define ENTRY_SYSCALL64_REG_(num, stk_sz, stk_tmpl, ...) \
    SYSCALL64_STUB_(num, "", "", ##__VA_ARGS__)

#define ENTRY_SYSCALL64_STK_(num, stk_sz, stk_tmpl, ...) \
    SYSCALL64_STUB_(num,                                 \
        "subq $"#stk_sz", %%rsp\n\t"                     \
        stk_tmpl,                                        \
        "addq $"#stk_sz", %%rsp\n\t",                    \
    ##__VA_ARGS__)


/* ========== ENTRY ARGS ========== */

#define SYSCALL64_ARG0_(ENT, nm, sz, tmpl, ...) \
    ENT(nm, sz, tmpl, ##__VA_ARGS__)


#define SYSCALL64_ARG1_(ENT, nm, sz, tmpl, a1, ...) ({           \
    REG_VAR_(ULONG_PTR, r10, a1);                                \
    SYSCALL64_ARG0_(ENT, nm, sz, tmpl, "r"(r10), ##__VA_ARGS__); \
})

#define SYSCALL64_ARG2_(ENT, nm, sz, tmpl, a1, a2, ...) ({           \
    REG_VAR_(ULONG_PTR, rdx, a2);                                    \
    SYSCALL64_ARG1_(ENT, nm, sz, tmpl, a1, "r"(rdx), ##__VA_ARGS__); \
})

#define SYSCALL64_ARG3_(ENT, nm, sz, tmpl, a1, a2, a3, ...) ({          \
    REG_VAR_(ULONG_PTR, r8, a3);                                        \
    SYSCALL64_ARG2_(ENT, nm, sz, tmpl, a1, a2, "r"(r8), ##__VA_ARGS__); \
})

#define SYSCALL64_ARG4_(ENT, nm, sz, tmpl, a1, a2, a3, a4, ...) ({          \
    REG_VAR_(ULONG_PTR, r9, a4);                                            \
    SYSCALL64_ARG3_(ENT, nm, sz, tmpl, a1, a2, a3, "r"(r9), ##__VA_ARGS__); \
})


#define SYSCALL64_ARG5_(ENT, nm, sz, tmpl, a1, a2, a3, a4, a5, ...) ({ \
    STK_VAR_(stk5, a5);                                                \
    SYSCALL64_ARG4_(ENT, nm, sz, STK_STORE_(stk5, 0x28) tmpl,          \
        a1, a2, a3, a4, [stk5]"r"(stk5), ##__VA_ARGS__);               \
})

#define SYSCALL64_ARG6_(ENT, nm, sz, tmpl, a1, a2, a3, a4, a5, a6, ...) ({ \
    STK_VAR_(stk6, a6);                                                    \
    SYSCALL64_ARG5_(ENT, nm, sz, STK_STORE_(stk6, 0x30) tmpl,              \
        a1, a2, a3, a4, a5, [stk6]"r"(stk6), ##__VA_ARGS__);               \
})

#define SYSCALL64_ARG7_(ENT, nm, sz, tmpl, a1, a2, a3, a4, a5, a6, a7, ...) ({ \
    STK_VAR_(stk7, a7);                                                        \
    SYSCALL64_ARG6_(ENT, nm, sz, STK_STORE_(stk7, 0x38) tmpl,                  \
        a1, a2, a3, a4, a5, a6, [stk7]"r"(stk7), ##__VA_ARGS__);               \
})

#define SYSCALL64_ARG8_(ENT, nm, sz, tmpl, a1, a2, a3, a4, a5, a6, a7, a8, ...) ({ \
    STK_VAR_(stk8, a8);                                                            \
    SYSCALL64_ARG7_(ENT, nm, sz, STK_STORE_(stk8, 0x40) tmpl,                      \
        a1, a2, a3, a4, a5, a6, a7, [stk8]"r"(stk8), ##__VA_ARGS__);               \
})

#define SYSCALL64_ARG9_(ENT, nm, sz, tmpl, a1, a2, a3, a4, a5, a6, a7, a8, a9, ...) ({ \
    STK_VAR_(stk9, a9);                                                                \
    SYSCALL64_ARG8_(ENT, nm, sz, STK_STORE_(stk9, 0x48) tmpl,                          \
        a1, a2, a3, a4, a5, a6, a7, a8, [stk9]"r"(stk9), ##__VA_ARGS__);               \
})


/* ========== WRAPPERS ========== */

#define WRAP_SYSCALL64_(ENT, ARGN, nm, sz, ...) \
    SYSCALL64_##ARGN##_(ENT, nm, sz, "", ##__VA_ARGS__)


#define WRAP_SYSCALL64_REG_(ARGN, nm, ...) \
    WRAP_SYSCALL64_(ENTRY_SYSCALL64_REG_, ARGN, nm, 0, ##__VA_ARGS__)

#define WRAP_SYSCALL64_STK_(ARGN, nm, sz, ...) \
    WRAP_SYSCALL64_(ENTRY_SYSCALL64_STK_, ARGN, nm, sz, ##__VA_ARGS__)


/* ========== PUBLIC ARGS ========== */

#define REG_SYSCALL64_ARG0_(nm, ...) \
    WRAP_SYSCALL64_REG_(ARG0, nm, ##__VA_ARGS__)

#define REG_SYSCALL64_ARG1_(nm, a1, ...) \
    WRAP_SYSCALL64_REG_(ARG1, nm, a1, ##__VA_ARGS__)

#define REG_SYSCALL64_ARG2_(nm, a1, a2, ...) \
    WRAP_SYSCALL64_REG_(ARG2, nm, a1, a2, ##__VA_ARGS__)

#define REG_SYSCALL64_ARG3_(nm, a1, a2, a3, ...) \
    WRAP_SYSCALL64_REG_(ARG3, nm, a1, a2, a3, ##__VA_ARGS__)

#define REG_SYSCALL64_ARG4_(nm, a1, a2, a3, a4, ...) \
    WRAP_SYSCALL64_REG_(ARG4, nm, a1, a2, a3, a4, ##__VA_ARGS__)


#define STK_SYSCALL64_ARG5_(nm, a1, a2, a3, a4, a5, ...) \
    WRAP_SYSCALL64_STK_(ARG5, nm, 0x30, a1, a2, a3, a4, a5, ##__VA_ARGS__)

#define STK_SYSCALL64_ARG6_(nm, a1, a2, a3, a4, a5, a6, ...) \
    WRAP_SYSCALL64_STK_(ARG6, nm, 0x40, a1, a2, a3, a4, a5, a6, ##__VA_ARGS__)

#define STK_SYSCALL64_ARG7_(nm, a1, a2, a3, a4, a5, a6, a7, ...) \
    WRAP_SYSCALL64_STK_(ARG7, nm, 0x40, a1, a2, a3, a4, a5, a6, a7, ##__VA_ARGS__)

#define STK_SYSCALL64_ARG8_(nm, a1, a2, a3, a4, a5, a6, a7, a8, ...) \
    WRAP_SYSCALL64_STK_(ARG8, nm, 0x50, a1, a2, a3, a4, a5, a6, a7, a8, ##__VA_ARGS__)

#define STK_SYSCALL64_ARG9_(nm, a1, a2, a3, a4, a5, a6, a7, a8, a9, ...) \
    WRAP_SYSCALL64_STK_(ARG9, nm, 0x50, a1, a2, a3, a4, a5, a6, a7, a8, a9, ##__VA_ARGS__)


/* ========== DISPATCHER ========== */

#define SYSCALL64_ARGS_SELECTOR_(_0, _1, _2, _3, _4, _5, _6, _7, _8, _9, _10, N, ...) N

#define SYSCALL64_ARGS_LIMIT_(...) \
    ASSERT_(0, "The number of syscall arguments exceeded the permitted limit.")


/* ========== OUTPUT FUNCTION ========== */

#define syscall(num, ...) SYSCALL64_ARGS_SELECTOR_(                \
    _, ##__VA_ARGS__, SYSCALL64_ARGS_LIMIT_,                       \
                                                                   \
    STK_SYSCALL64_ARG9_, STK_SYSCALL64_ARG8_, STK_SYSCALL64_ARG7_, \
    STK_SYSCALL64_ARG6_, STK_SYSCALL64_ARG5_,                      \
                                                                   \
    REG_SYSCALL64_ARG4_, REG_SYSCALL64_ARG3_, REG_SYSCALL64_ARG2_, \
    REG_SYSCALL64_ARG1_, REG_SYSCALL64_ARG0_                       \
)(num, ##__VA_ARGS__)

#endif /* USING_DIRECT_SYSCALL */


#endif /* PELDR_X86_64_H */
