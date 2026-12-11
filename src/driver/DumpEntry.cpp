#include "Utils/Utils.h"
#include "Core/Offsets.h"
#include "Memory/MemoryManager.h"
#include "DumpComms.h"
#include "DumpConfig.h"
#include "DumpOperations.h"

static DumpComms::Context g_Comms = {};

static void DumpWorker(PVOID)
{
    KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY - 1);

    LARGE_INTEGER delay;
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[mmallocate] worker up\n");

    for (;;)
    {
        __try
        {
            if (!g_Comms.Connected && !NT_SUCCESS(DumpComms::FindAndConnect(g_Comms)))
            {
                delay.QuadPart = -DUMP_RETRY_MS * 10000LL;
                KeDelayExecutionThread(KernelMode, FALSE, &delay);
                continue;
            }

            if (!DumpComms::IsAlive(g_Comms))
            {
                DumpComms::Disconnect(g_Comms);
                continue;
            }

            CommunicationPacket* packet = DumpComms::GetPacket(g_Comms);
            if (!packet)
            {
                DumpComms::Disconnect(g_Comms);
                continue;
            }

            if (packet->Lock == 1)
            {
                DumpOperations::Handle(packet);
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {

            CommunicationPacket* packet = DumpComms::GetPacket(g_Comms);
            if (packet && packet->Lock == 1)
            {
                SetPacketStatus(packet, PacketStatus::Failed);
                packet->Lock = 0;
            }

            if (g_Comms.Connected && !DumpComms::IsAlive(g_Comms))
            {
                DumpComms::Disconnect(g_Comms);
            }
        }

        delay.QuadPart = -DUMP_BREATHE_MS * 10000LL;
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
}

extern "C" NTSTATUS DriverEntry(PVOID BaseAddress, ULONG Size)
{
    UNREFERENCED_PARAMETER(BaseAddress);
    UNREFERENCED_PARAMETER(Size);

    RtlZeroMemory(&g_Comms, sizeof(g_Comms));

    NTSTATUS status = Offsets::Initialize();
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[mmallocate] Offsets::Initialize failed 0x%X\n", status);
        return status;
    }

    status = MemoryManager::Initialize();
    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[mmallocate] MemoryManager::Initialize failed 0x%X\n", status);
        return status;
    }

    HANDLE thread = nullptr;
    status = PsCreateSystemThread(&thread, THREAD_ALL_ACCESS, nullptr, nullptr, nullptr,
        reinterpret_cast<PKSTART_ROUTINE>(DumpWorker), nullptr);

    if (!NT_SUCCESS(status))
    {
        return status;
    }

    ZwClose(thread);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[mmallocate] loaded on Windows build %u\n", Offsets::GetBuildNumber());

    return STATUS_SUCCESS;
}
