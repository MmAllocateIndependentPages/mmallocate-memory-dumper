#pragma once

#include "Protocol.h"

inline constexpr ULONG64 kDumpHandshakeMagic = 0xDEADBEEFCAFEBABEULL;

enum DumpOperation : ULONG32 {

    DumpSuspendProcess = 0x200,

    DumpResumeProcess = 0x201,

    DumpQueryTarget = 0x202,

    DumpQueryModules = 0x203
};

struct DumpTargetInfo {
    ULONG64 Base;
    ULONG64 SizeOfImage;

    ULONG64 Pid;
};

struct DumpModuleInfo {
    ULONG64 Base;
    ULONG32 SizeOfImage;
    ULONG32 Flags;
    WCHAR   Name[64];
    WCHAR   Path[260];
};

inline constexpr ULONG32 kDumpMaxModules = 12;
