#pragma once
#include "Utils/Utils.h"
#include "MemoryManager.h"

typedef struct _SYSTEM_PROCESS_INFO {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER Reserved[3];
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    KPRIORITY BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
} SYSTEM_PROCESS_INFO, * PSYSTEM_PROCESS_INFO;

EXTERN_C NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    _In_ ULONG SystemInformationClass,
    _Out_ PVOID SystemInformation,
    _In_ ULONG SystemInformationLength,
    _Out_opt_ PULONG ReturnLength
);

class ProcessInfo {
public:
    static NTSTATUS GetProcessIdByName(const WCHAR* Name, ULONG* OutPid);
    static PPEB GetPeb(PEPROCESS Process);
    static NTSTATUS GetModuleBase(PEPROCESS Process, const WCHAR* ModuleName, UINT64* OutBase);
};
