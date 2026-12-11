#include "DumpOperations.h"
#include "DumpProtocol.h"
#include "DumpConfig.h"
#include "Memory/MemoryManager.h"
#include "Memory/ProcessInfo.h"

extern "C" {
    NTKERNELAPI NTSTATUS PsSuspendProcess(PEPROCESS Process);
    NTKERNELAPI NTSTATUS PsResumeProcess(PEPROCESS Process);
}

namespace {

constexpr ULONG64 kPebLdr               = 0x18;
constexpr ULONG64 kLdrInLoadOrderList   = 0x10;
constexpr ULONG64 kLdrDllBase           = 0x30;
constexpr ULONG64 kLdrSizeOfImage       = 0x40;
constexpr ULONG64 kLdrFullDllName       = 0x48;
constexpr ULONG64 kLdrBaseDllName       = 0x58;
constexpr ULONG64 kUnicodeBuffer        = 0x08;

constexpr ULONG32 kMaxWalkedModules = 1024;

bool ReadU32(PEPROCESS process, ULONG64 address, ULONG32& out) {
    return NT_SUCCESS(MemoryManager::Read(process, address, &out, sizeof(out)));
}

bool ReadU64(PEPROCESS process, ULONG64 address, ULONG64& out) {
    return NT_SUCCESS(MemoryManager::Read(process, address, &out, sizeof(out)));
}

bool ReadUnicodeString(PEPROCESS process, ULONG64 address, WCHAR* out, ULONG32 capacityChars) {
    if (!out || capacityChars == 0) return false;
    out[0] = 0;

    USHORT length = 0;
    ULONG64 buffer = 0;

    if (!NT_SUCCESS(MemoryManager::Read(process, address, &length, sizeof(length)))) return false;
    if (!NT_SUCCESS(MemoryManager::Read(process, address + kUnicodeBuffer, &buffer, sizeof(buffer)))) return false;
    if (!length || !buffer) return false;

    ULONG32 chars = length / sizeof(WCHAR);
    if (chars >= capacityChars) chars = capacityChars - 1;

    if (!NT_SUCCESS(MemoryManager::Read(process, buffer, out, chars * sizeof(WCHAR)))) return false;

    out[chars] = 0;
    return true;
}

bool ReadImageSize(PEPROCESS process, ULONG64 base, ULONG64& sizeOfImage) {
    UCHAR headers[0x1000] = {};

    if (!NT_SUCCESS(MemoryManager::Read(process, base, headers, sizeof(headers)))) return false;

    if (headers[0] != 'M' || headers[1] != 'Z') return false;

    const ULONG peOffset = *reinterpret_cast<ULONG*>(headers + 0x3C);
    if (peOffset + 0x40 > sizeof(headers)) return false;
    if (memcmp(headers + peOffset, "PE\0\0", 4) != 0) return false;

    const ULONG coff = peOffset + 4;
    const USHORT optionalSize = *reinterpret_cast<USHORT*>(headers + coff + 16);
    const ULONG optional = coff + 20;
    if (optional + optionalSize > sizeof(headers)) return false;
    if (*reinterpret_cast<USHORT*>(headers + optional) != 0x20B) return false;

    sizeOfImage = *reinterpret_cast<ULONG*>(headers + optional + 56);
    return sizeOfImage != 0;
}

}

NTSTATUS DumpOperations::CopyToUser(UINT64 userBuffer, const void* source, SIZE_T size) {
    if (!userBuffer || !source || !size) return STATUS_INVALID_PARAMETER;

    __try {
        ProbeForWrite(reinterpret_cast<PVOID>(userBuffer), size, 1);
        RtlCopyMemory(reinterpret_cast<PVOID>(userBuffer), source, size);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return STATUS_ACCESS_VIOLATION;
    }

    return STATUS_SUCCESS;
}

void DumpOperations::Handle(CommunicationPacket* pkt) {
    switch (static_cast<ULONG32>(pkt->Operation)) {
    case static_cast<ULONG32>(OperationType::Read):         HandleRead(pkt); break;
    case static_cast<ULONG32>(OperationType::DumpChunk):    HandleDumpChunk(pkt); break;
    case static_cast<ULONG32>(OperationType::GetProcessId): HandleGetProcessId(pkt); break;
    case DumpSuspendProcess:                                HandleSuspend(pkt); break;
    case DumpResumeProcess:                                 HandleResume(pkt); break;
    case DumpQueryTarget:                                   HandleQueryTarget(pkt); break;
    case DumpQueryModules:                                  HandleQueryModules(pkt); break;

    default:
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[DumpDriver] refusing operation 0x%X\n", static_cast<ULONG32>(pkt->Operation));
        SetPacketStatus(pkt, PacketStatus::Failed);
        break;
    }

    pkt->Lock = 0;
}

void DumpOperations::HandleRead(CommunicationPacket* pkt) {
    if (!pkt->TargetPid || !pkt->TargetAddress || !pkt->Size || !pkt->UsermodeBuffer ||
        pkt->Size > 0x4000) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    PEPROCESS process = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(pkt->TargetPid), &process)) || !process) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    NTSTATUS status = STATUS_UNSUCCESSFUL;

    __try {
        UCHAR contents[0x4000] = {};
        status = MemoryManager::Read(process, pkt->TargetAddress, contents, static_cast<SIZE_T>(pkt->Size));

        if (NT_SUCCESS(status)) {
            status = CopyToUser(pkt->UsermodeBuffer, contents, static_cast<SIZE_T>(pkt->Size));
        }

        SecureMemoryZero(contents, sizeof(contents));
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_ACCESS_VIOLATION;
    }

    ObDereferenceObject(process);
    SetPacketStatus(pkt, NT_SUCCESS(status) ? PacketStatus::Ok : PacketStatus::Failed);
}

void DumpOperations::HandleDumpChunk(CommunicationPacket* pkt) {
    if (!pkt->TargetPid || !pkt->TargetAddress || !pkt->Size || !pkt->UsermodeBuffer ||
        pkt->Size > kDumpChunkBytes || (pkt->Size % kDumpPageBytes) != 0) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    for (ULONG64 word = 0; word < kDumpHoleWords; ++word) {
        pkt->DumpHoles[word] = 0;
    }

    PEPROCESS process = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(pkt->TargetPid), &process)) || !process) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    const ULONG64 pages = pkt->Size / kDumpPageBytes;
    ULONG64 readable = 0;

    __try {
        for (ULONG64 page = 0; page < pages; ++page) {
            UCHAR contents[kDumpPageBytes];
            const ULONG64 destination = pkt->UsermodeBuffer + page * kDumpPageBytes;
            const ULONG64 address = pkt->TargetAddress + page * kDumpPageBytes;

            NTSTATUS readStatus = MemoryManager::Read(process, address, contents, sizeof(contents));

            if (NT_SUCCESS(readStatus)) {
                readStatus = CopyToUser(destination, contents, sizeof(contents));

                if (NT_SUCCESS(readStatus)) {
                    ++readable;
                }
            }

            if (!NT_SUCCESS(readStatus)) {
                pkt->DumpHoles[page / 64] |= (1ULL << (page % 64));
                RtlZeroMemory(contents, sizeof(contents));
                CopyToUser(destination, contents, sizeof(contents));
            }

            SecureMemoryZero(contents, sizeof(contents));
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        readable = 0;
    }

    ObDereferenceObject(process);
    SetPacketStatus(pkt, readable ? PacketStatus::Ok : PacketStatus::Failed);
}

void DumpOperations::HandleGetProcessId(CommunicationPacket* pkt) {
    if (!pkt->ProcessName[0]) {
        pkt->ProcessIdResult = 0;
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    ULONG pid = 0;
    if (NT_SUCCESS(ProcessInfo::GetProcessIdByName(pkt->ProcessName, &pid)) && pid != 0) {
        pkt->ProcessIdResult = pid;
        SetPacketStatus(pkt, PacketStatus::Ok);
    }
    else {
        pkt->ProcessIdResult = 0;
        SetPacketStatus(pkt, PacketStatus::Failed);
    }
}

void DumpOperations::HandleQueryTarget(CommunicationPacket* pkt) {
    if (!pkt->TargetPid) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    PEPROCESS process = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(pkt->TargetPid), &process)) || !process) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    UINT64 base = 0;
    NTSTATUS status = ProcessInfo::GetModuleBase(process, L"", &base);

    ULONG64 sizeOfImage = 0;
    if (NT_SUCCESS(status) && base) {

        ReadImageSize(process, base, sizeOfImage);
    }

    ObDereferenceObject(process);

    DumpTargetInfo* info = reinterpret_cast<DumpTargetInfo*>(pkt->BatchOps);
    info->Base = base;
    info->SizeOfImage = sizeOfImage;
    info->Pid = pkt->TargetPid;

    SetPacketStatus(pkt, (NT_SUCCESS(status) && base) ? PacketStatus::Ok : PacketStatus::Failed);
}

void DumpOperations::HandleQueryModules(CommunicationPacket* pkt) {
    pkt->BatchCount = 0;

    if (!pkt->TargetPid) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    PEPROCESS process = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(pkt->TargetPid), &process)) || !process) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    const ULONG32 start = static_cast<ULONG32>(pkt->Value);
    DumpModuleInfo* modules = reinterpret_cast<DumpModuleInfo*>(pkt->BatchOps);

    ULONG32 written = 0;
    bool ok = false;

    __try {
        PPEB peb = ProcessInfo::GetPeb(process);
        ULONG64 ldr = 0;
        ULONG64 head = 0;

        if (peb && ReadU64(process, reinterpret_cast<ULONG64>(peb) + kPebLdr, ldr) && ldr &&
            ReadU64(process, ldr + kLdrInLoadOrderList, head) && head) {

            ULONG64 current = head;
            ULONG32 index = 0;

            while (index < kMaxWalkedModules) {
                ULONG64 next = 0;
                if (!ReadU64(process, current, next) || !next) break;

                current = next;
                if (current == head) break;

                ULONG64 base = 0;
                ULONG32 sizeOfImage = 0;
                WCHAR name[64] = {};
                WCHAR path[260] = {};

                ReadU64(process, current + kLdrDllBase, base);
                ReadU32(process, current + kLdrSizeOfImage, sizeOfImage);
                ReadUnicodeString(process, current + kLdrBaseDllName, name, 64);
                ReadUnicodeString(process, current + kLdrFullDllName, path, 260);

                if (index >= start && written < kDumpMaxModules && base && sizeOfImage) {
                    DumpModuleInfo& module = modules[written];
                    module.Base = base;
                    module.SizeOfImage = sizeOfImage;
                    module.Flags = 0;

                    for (size_t character = 0; character < 63; ++character) {
                        module.Name[character] = name[character];
                        if (!name[character]) break;
                    }
                    module.Name[63] = 0;

                    for (size_t character = 0; character < 259; ++character) {
                        module.Path[character] = path[character];
                        if (!path[character]) break;
                    }
                    module.Path[259] = 0;

                    ++written;
                }

                ++index;
            }

            ok = true;
            pkt->BatchCount = written;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }

    ObDereferenceObject(process);

    SetPacketStatus(pkt, ok ? PacketStatus::Ok : PacketStatus::Failed);
}

void DumpOperations::HandleSuspend(CommunicationPacket* pkt) {
    if (!pkt->TargetPid) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    PEPROCESS process = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(pkt->TargetPid), &process)) || !process) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    const NTSTATUS status = PsSuspendProcess(process);
    ObDereferenceObject(process);

    SetPacketStatus(pkt, NT_SUCCESS(status) ? PacketStatus::Ok : PacketStatus::Failed);
}

void DumpOperations::HandleResume(CommunicationPacket* pkt) {
    if (!pkt->TargetPid) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    PEPROCESS process = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(pkt->TargetPid), &process)) || !process) {
        SetPacketStatus(pkt, PacketStatus::Failed);
        return;
    }

    const NTSTATUS status = PsResumeProcess(process);
    ObDereferenceObject(process);

    SetPacketStatus(pkt, NT_SUCCESS(status) ? PacketStatus::Ok : PacketStatus::Failed);
}
