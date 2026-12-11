#include "ProcessInfo.h"

NTSTATUS ProcessInfo::GetProcessIdByName(const WCHAR* Name, ULONG* OutPid) {
    if (!Name || !OutPid) return STATUS_INVALID_PARAMETER;
    *OutPid = 0;

    ULONG bufSize = 0x100000;
    PVOID buffer = ExAllocatePoolZero(NonPagedPool, bufSize, 'pysS');
    if (!buffer) return STATUS_INSUFFICIENT_RESOURCES;

    ULONG returnLength = 0;
    NTSTATUS status = ZwQuerySystemInformation(5, buffer, bufSize, &returnLength);

    if (!NT_SUCCESS(status) && status != STATUS_INFO_LENGTH_MISMATCH) {
        ExFreePoolWithTag(buffer, 'pysS');
        return status;
    }

    PSYSTEM_PROCESS_INFO proc = reinterpret_cast<PSYSTEM_PROCESS_INFO>(buffer);

    ULONG bestPid = 0;
    LARGE_INTEGER bestCreated = {};

    while (TRUE) {
        if (proc->ImageName.Buffer && proc->ImageName.Length > 0) {
            if (_wcsicmp(proc->ImageName.Buffer, Name) == 0) {
                if (bestPid == 0 || proc->CreateTime.QuadPart > bestCreated.QuadPart) {
                    bestPid = static_cast<ULONG>(reinterpret_cast<ULONG_PTR>(proc->UniqueProcessId));
                    bestCreated = proc->CreateTime;
                }
            }
        }

        if (proc->NextEntryOffset == 0) break;
        proc = reinterpret_cast<PSYSTEM_PROCESS_INFO>(
            reinterpret_cast<PUCHAR>(proc) + proc->NextEntryOffset);
    }

    ExFreePoolWithTag(buffer, 'pysS');

    if (bestPid == 0) return STATUS_NOT_FOUND;
    *OutPid = bestPid;
    return STATUS_SUCCESS;
}

PPEB ProcessInfo::GetPeb(PEPROCESS Process) {
    if (!Process) return nullptr;

#if ENABLE_PEB_VIA_ATTACH
    __try {
        KAPC_STATE apc;
        KeStackAttachProcess(Process, &apc);
        PPEB peb = reinterpret_cast<PPEB>(__readgsqword(0x60));
        KeUnstackDetachProcess(&apc);
        return peb;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
#else
    return PsGetProcessPeb(Process);
#endif
}

NTSTATUS ProcessInfo::GetModuleBase(PEPROCESS Process, const WCHAR* ModuleName, UINT64* OutBase) {
    if (!Process || !ModuleName || !OutBase) return STATUS_INVALID_PARAMETER;
    *OutBase = 0;

#if ENABLE_PEB_VIA_ATTACH
    __try {
        KAPC_STATE apc;
        KeStackAttachProcess(Process, &apc);

        PPEB peb = reinterpret_cast<PPEB>(__readgsqword(0x60));
        if (!peb) {
            KeUnstackDetachProcess(&apc);
            return STATUS_NOT_FOUND;
        }

        if (ModuleName[0] == 0 || wcsstr(ModuleName, L".exe")) {
            *OutBase = reinterpret_cast<UINT64>(peb->ImageBaseAddress);
            KeUnstackDetachProcess(&apc);
            return STATUS_SUCCESS;
        }

        if (!peb->Ldr) {
            KeUnstackDetachProcess(&apc);
            return STATUS_NOT_FOUND;
        }

        PPEB_LDR_DATA ldr = peb->Ldr;

        for (PLIST_ENTRY entry = ldr->InLoadOrderModuleList.Flink;
            entry != &ldr->InLoadOrderModuleList;
            entry = entry->Flink) {

            PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(entry,
                LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

            if (mod->BaseDllName.Buffer && mod->BaseDllName.Length > 0) {
                if (_wcsicmp(mod->BaseDllName.Buffer, ModuleName) == 0) {
                    *OutBase = reinterpret_cast<UINT64>(mod->DllBase);
                    KeUnstackDetachProcess(&apc);
                    return STATUS_SUCCESS;
                }
            }
        }

        KeUnstackDetachProcess(&apc);
        return STATUS_NOT_FOUND;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return STATUS_ACCESS_VIOLATION;
    }
#else
    __try {
        PPEB pebAddr = GetPeb(Process);
        if (!pebAddr) return STATUS_NOT_FOUND;

        PEB peb = {};
        NTSTATUS status = MemoryManager::Read(Process,
            reinterpret_cast<UINT64>(pebAddr), &peb, sizeof(PEB));
        if (!NT_SUCCESS(status)) return status;

        if (ModuleName[0] == 0 || wcsstr(ModuleName, L".exe")) {
            *OutBase = reinterpret_cast<UINT64>(peb.ImageBaseAddress);
            return STATUS_SUCCESS;
        }

        if (!peb.Ldr) return STATUS_NOT_FOUND;

        PEB_LDR_DATA ldr = {};
        status = MemoryManager::Read(Process, reinterpret_cast<UINT64>(peb.Ldr),
            &ldr, sizeof(PEB_LDR_DATA));
        if (!NT_SUCCESS(status)) return status;

        UINT64 listHead = reinterpret_cast<UINT64>(peb.Ldr) +
            FIELD_OFFSET(PEB_LDR_DATA, InLoadOrderModuleList);
        UINT64 current = reinterpret_cast<UINT64>(ldr.InLoadOrderModuleList.Flink);

        int maxIter = 500;
        while (current != listHead && maxIter-- > 0) {
            if (current < 0x1000) break;

            LDR_DATA_TABLE_ENTRY entry = {};
            status = MemoryManager::Read(Process, current,
                &entry, sizeof(LDR_DATA_TABLE_ENTRY));
            if (!NT_SUCCESS(status)) break;

            if (entry.BaseDllName.Length > 0 && entry.BaseDllName.Length < 520 &&
                entry.BaseDllName.Buffer) {

                WCHAR name[260] = {};
                SIZE_T readSize = min(entry.BaseDllName.Length, sizeof(name) - sizeof(WCHAR));

                status = MemoryManager::Read(Process,
                    reinterpret_cast<UINT64>(entry.BaseDllName.Buffer),
                    name, readSize);

                if (NT_SUCCESS(status) && _wcsicmp(name, ModuleName) == 0) {
                    *OutBase = reinterpret_cast<UINT64>(entry.DllBase);
                    return STATUS_SUCCESS;
                }
            }

            current = reinterpret_cast<UINT64>(entry.InLoadOrderLinks.Flink);
        }

        return STATUS_NOT_FOUND;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return STATUS_ACCESS_VIOLATION;
    }
#endif
}
