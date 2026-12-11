#pragma once
#include "Config.h"

namespace Page {
    constexpr UINT64 Size = 0x1000;
    constexpr UINT64 Mask = 0xFFF;
    constexpr UINT64 PhysMask = 0x000FFFFFFFFFF000ULL;
}

using MmCopyMemoryFn = NTSTATUS(NTAPI*)(
    PVOID Destination,
    MM_COPY_ADDRESS Source,
    SIZE_T Length,
    ULONG Flags,
    PSIZE_T BytesTransferred
    );

struct CacheEntry {
    ULONG64 Key;
    ULONG64 Value;
    ULONG64 Extra;
    LARGE_INTEGER Timestamp;
    BOOLEAN Valid;
};

typedef struct _PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
} PEB_LDR_DATA, * PPEB_LDR_DATA;

typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;

typedef struct _PEB {
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    UCHAR Padding[5];
    PVOID Mutant;
    PVOID ImageBaseAddress;
    PPEB_LDR_DATA Ldr;
} PEB, * PPEB;

typedef struct _KLDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    PVOID ExceptionTable;
    ULONG ExceptionTableSize;
    PVOID GpValue;
    PVOID NonPagedDebugInfo;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} KLDR_DATA_TABLE_ENTRY, * PKLDR_DATA_TABLE_ENTRY;

extern "C" NTKERNELAPI PPEB PsGetProcessPeb(PEPROCESS Process);
extern "C" NTKERNELAPI PLIST_ENTRY PsLoadedModuleList;
