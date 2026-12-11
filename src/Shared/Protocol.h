#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <Windows.h>
#endif

#define COMM_BUFFER_ADDRESS 0x0000000050000000ULL
#define MAX_BATCH_OPERATIONS 256

constexpr ULONG64 kDumpHoleWords  = 32;
constexpr ULONG64 kDumpPageBytes  = 0x1000;
constexpr ULONG64 kDumpChunkBytes = kDumpHoleWords * 64 * kDumpPageBytes;

enum class OperationType : ULONG32 {
    None           = 0,
    Read           = 1,
    Write          = 2,
    GetModuleBase  = 3,
    GetPeb         = 4,
    BatchRead      = 5,
    ProtectWindow  = 6,
    GetProcessId   = 7,
    MouseMove      = 8,
    SessionRefresh = 9,
    SetPeer        = 10,
    DumpChunk      = 11
};

enum class PacketStatus : ULONG32 {
    Pending = 0,
    Ok      = 1,
    Failed  = 2,
};

struct BatchOperation {
    ULONG64 Address;
    ULONG64 Size;
    ULONG64 OutputOffset;
    ULONG64 Reserved;
};

struct CommunicationPacket {
    volatile BOOLEAN Lock;
    BOOLEAN DebugPrint;
    OperationType Operation;
    ULONG64 TargetPid;
    ULONG64 TargetAddress;
    ULONG64 Size;
    ULONG64 UsermodeBuffer;
    ULONG64 Value;
    WCHAR ModuleName[260];
    ULONG64 ModuleBaseResult;
    ULONG64 PebAddressResult;
    ULONG32 BatchCount;
    BatchOperation BatchOps[MAX_BATCH_OPERATIONS];

    ULONG64 WindowHandle;
    ULONG32 ProtectionValue;
    ULONG32 Reserved2;

    WCHAR ProcessName[260];
    ULONG64 ProcessIdResult;

    LONG MouseX;
    LONG MouseY;
    USHORT MouseButtonFlags;
    USHORT MouseFlags;

    ULONG64 DumpHoles[kDumpHoleWords];

    volatile ULONG64 Status;
};

inline void SetPacketStatus(CommunicationPacket* packet, PacketStatus status) {
    packet->Status = static_cast<ULONG64>(status);
}

inline PacketStatus GetPacketStatus(const CommunicationPacket* packet) {
    return static_cast<PacketStatus>(packet->Status);
}
