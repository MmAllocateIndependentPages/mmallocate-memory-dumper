#pragma once
#include "Core/Types.h"
#include <intrin.h>
#include <ntimage.h>

inline PVOID GetKernelExport(PCWSTR Name) {
    UNICODE_STRING funcName;
    RtlInitUnicodeString(&funcName, Name);
    return MmGetSystemRoutineAddress(&funcName);
}

inline void SecureMemoryCopy(PVOID Dest, const void* Src, SIZE_T Size) {
    __movsb(static_cast<PUCHAR>(Dest), static_cast<const UCHAR*>(Src), Size);
}

inline void SecureMemoryZero(PVOID Dest, SIZE_T Size) {
    volatile UCHAR* p = static_cast<volatile UCHAR*>(Dest);
    while (Size--) *p++ = 0;
    _ReadWriteBarrier();
}

template <typename T>
constexpr T Min(T a, T b) { return (a < b) ? a : b; }

inline SIZE_T HashKey(ULONG64 key, SIZE_T cacheSize) {
    key ^= key >> 33;
    key *= 0xff51afd7ed558ccdULL;
    key ^= key >> 33;
    return static_cast<SIZE_T>(key & (cacheSize - 1));
}

inline BOOLEAN IsTimestampExpired(LARGE_INTEGER timestamp, LONGLONG ttlMs) {
    LARGE_INTEGER now;
    KeQuerySystemTime(&now);
    LONGLONG ageMs = (now.QuadPart - timestamp.QuadPart) / 10000LL;
    return ageMs > ttlMs;
}

#define TO_RVA(address, offset) (address + (INT32)((*(INT32*)(address + offset) + offset) + sizeof(INT32)))

inline PIMAGE_SECTION_HEADER GetSectionHeader(ULONG64 ImageBase, const char* SectionName) {
    if (!ImageBase || !SectionName) return nullptr;

    __try {
        auto dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(ImageBase);
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;

        auto ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS64>(ImageBase + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) return nullptr;

        auto section = reinterpret_cast<PIMAGE_SECTION_HEADER>(ntHeaders + 1);

        for (USHORT i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++) {
            if (strcmp(reinterpret_cast<const char*>(section->Name), SectionName) == 0) {
                return section;
            }
            section++;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}

    return nullptr;
}

inline PKLDR_DATA_TABLE_ENTRY GetModuleByName(const WCHAR* ModuleName) {
    if (!PsLoadedModuleList || !ModuleName) return nullptr;

    __try {
        UNICODE_STRING targetName;
        RtlInitUnicodeString(&targetName, ModuleName);

        for (PLIST_ENTRY entry = PsLoadedModuleList->Flink;
            entry != PsLoadedModuleList;
            entry = entry->Flink) {

            auto ldrEntry = CONTAINING_RECORD(entry, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

            if (RtlEqualUnicodeString(&ldrEntry->BaseDllName, &targetName, TRUE)) {
                return ldrEntry;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}

    return nullptr;
}

inline bool PatternCompare(const UCHAR* Data, const UCHAR* Pattern, const char* Mask) {
    for (; *Mask; ++Mask, ++Data, ++Pattern) {
        if (*Mask == 'x' && *Data != *Pattern) {
            return false;
        }
    }
    return true;
}

inline ULONG64 FindPattern(ULONG64 Base, SIZE_T Size, const UCHAR* Pattern, const char* Mask) {
    SIZE_T patternLength = strlen(Mask);

    for (SIZE_T i = 0; i < Size - patternLength; i++) {
        if (PatternCompare(reinterpret_cast<const UCHAR*>(Base + i), Pattern, Mask)) {
            return Base + i;
        }
    }

    return 0;
}

inline ULONG64 FindPatternInSection(const WCHAR* ModuleName, const char* SectionName,
    const UCHAR* Pattern, const char* Mask) {
    auto ldrEntry = GetModuleByName(ModuleName);
    if (!ldrEntry) return 0;

    ULONG64 moduleBase = reinterpret_cast<ULONG64>(ldrEntry->DllBase);
    auto section = GetSectionHeader(moduleBase, SectionName);
    if (!section) return 0;

    return FindPattern(moduleBase + section->VirtualAddress,
        section->Misc.VirtualSize, Pattern, Mask);
}

extern "C" {
    NTKERNELAPI
        NTSTATUS
        ObReferenceObjectByName(
            _In_ PUNICODE_STRING ObjectName,
            _In_ ULONG Attributes,
            _In_opt_ PACCESS_STATE AccessState,
            _In_opt_ ACCESS_MASK DesiredAccess,
            _In_ POBJECT_TYPE ObjectType,
            _In_ KPROCESSOR_MODE AccessMode,
            _Inout_opt_ PVOID ParseContext,
            _Out_ PVOID* Object
        );

    extern POBJECT_TYPE* IoDriverObjectType;
}
