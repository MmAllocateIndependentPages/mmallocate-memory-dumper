#include "DumpComms.h"
#include "DumpConfig.h"
#include "DumpProtocol.h"
#include "Memory/ProcessInfo.h"
#include "Memory/MemoryManager.h"

typedef struct _SYSTEM_PROCESS_INFORMATION_ENTRY {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER Reserved[3];
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
} SYSTEM_PROCESS_INFORMATION_ENTRY;

NTSTATUS DumpComms::ConnectToProcess(Context& ctx, PEPROCESS process) {
    if (!process) return STATUS_INVALID_PARAMETER;

    ctx.TargetProcess = process;
    ctx.TargetProcessId = PsGetProcessId(process);

    NTSTATUS status = Attach(ctx);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(process);
        ctx.TargetProcess = nullptr;
        ctx.TargetProcessId = nullptr;
        return status;
    }

    ctx.Connected = TRUE;
    return STATUS_SUCCESS;
}

NTSTATUS DumpComms::FindAndConnect(Context& ctx) {
    if (ctx.Connected && ctx.TargetProcess && ctx.Attached && IsAlive(ctx)) {
        return STATUS_SUCCESS;
    }

    if (ctx.Connected) {
        Disconnect(ctx);
    }

    // enumerate
    ULONG bufSize = 1024 * 256;
    PVOID buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, bufSize, 'mmAL');
    if (!buf) return STATUS_INSUFFICIENT_RESOURCES;

    ULONG needed = 0;
    NTSTATUS status = ZwQuerySystemInformation(5, buf, bufSize, &needed);

    if (status == STATUS_INFO_LENGTH_MISMATCH) {
        ExFreePoolWithTag(buf, 'mmAL');
        bufSize = needed + 4096;
        buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, bufSize, 'mmAL');
        if (!buf) return STATUS_INSUFFICIENT_RESOURCES;
        status = ZwQuerySystemInformation(5, buf, bufSize, &needed);
    }

    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(buf, 'mmAL');
        return status;
    }

    // offset
    const ULONG64 statusVA = COMM_BUFFER_ADDRESS +
        reinterpret_cast<ULONG_PTR>(&reinterpret_cast<CommunicationPacket*>(0)->Status);

    auto* entry = reinterpret_cast<SYSTEM_PROCESS_INFORMATION_ENTRY*>(buf);
    NTSTATUS result = STATUS_NOT_FOUND;

    for (;;) {
        if (entry->UniqueProcessId && entry->ImageName.Buffer && entry->ImageName.Length > 0) {
            UNICODE_STRING targetName;
            RtlInitUnicodeString(&targetName, DUMP_HOST_NAME);

            if (RtlCompareUnicodeString(&entry->ImageName, &targetName, TRUE) == 0) {
                PEPROCESS process = nullptr;
                if (NT_SUCCESS(PsLookupProcessByProcessId(entry->UniqueProcessId, &process))) {
                    // read
                    ULONG64 magic = 0;
                    NTSTATUS readSt = MemoryManager::Read(process, statusVA, &magic, sizeof(magic));

                    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                        "[mmallocate] pid %u: Read(0x%llX) = 0x%llX (st=0x%X)\n",
                        static_cast<ULONG>(reinterpret_cast<ULONG_PTR>(entry->UniqueProcessId)),
                        statusVA, magic, readSt);

                    if (NT_SUCCESS(readSt) && magic == kDumpHandshakeMagic) {
                        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                            "[mmallocate] magic confirmed, connecting\n");
                        result = ConnectToProcess(ctx, process);
                        if (NT_SUCCESS(result)) break;
                    }

                    ObDereferenceObject(process);
                }
            }
        }

        if (entry->NextEntryOffset == 0) break;
        entry = reinterpret_cast<SYSTEM_PROCESS_INFORMATION_ENTRY*>(
            reinterpret_cast<PUCHAR>(entry) + entry->NextEntryOffset);
    }

    ExFreePoolWithTag(buf, 'mmAL');
    return result;
}

NTSTATUS DumpComms::Attach(Context& ctx) {
    if (ctx.Attached || !ctx.TargetProcess) return STATUS_INVALID_PARAMETER;

    __try {
        KeStackAttachProcess(ctx.TargetProcess, &ctx.ApcState);
        ctx.Attached = TRUE;

        ctx.CommBuffer = reinterpret_cast<CommunicationPacket*>(COMM_BUFFER_ADDRESS);

        if (!MmIsAddressValid(ctx.CommBuffer)) {
            KeUnstackDetachProcess(&ctx.ApcState);
            ctx.Attached = FALSE;
            ctx.CommBuffer = nullptr;
            return STATUS_INVALID_ADDRESS;
        }

        SecureMemoryZero(ctx.CommBuffer, sizeof(CommunicationPacket));

        return STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        ctx.Attached = FALSE;
        ctx.CommBuffer = nullptr;
        return STATUS_ACCESS_VIOLATION;
    }
}

void DumpComms::Detach(Context& ctx) {
    if (!ctx.Attached) return;

    __try {
        KeUnstackDetachProcess(&ctx.ApcState);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
    }

    ctx.Attached = FALSE;
    ctx.CommBuffer = nullptr;
}

void DumpComms::Disconnect(Context& ctx) {
    Detach(ctx);

    if (ctx.TargetProcess) {
        ObDereferenceObject(ctx.TargetProcess);
        ctx.TargetProcess = nullptr;
    }

    ctx.TargetProcessId = nullptr;
    ctx.Connected = FALSE;
}

BOOLEAN DumpComms::IsAlive(Context& ctx) {
    if (!ctx.TargetProcess || !ctx.TargetProcessId) return FALSE;

    PEPROCESS proc = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(ctx.TargetProcessId, &proc)) || !proc) return FALSE;

    const BOOLEAN alive = (PsGetProcessExitStatus(proc) == STATUS_PENDING);
    ObDereferenceObject(proc);

    return alive;
}

CommunicationPacket* DumpComms::GetPacket(Context& ctx) {
    if (!ctx.Attached || !ctx.CommBuffer) return nullptr;
    return ctx.CommBuffer;
}
