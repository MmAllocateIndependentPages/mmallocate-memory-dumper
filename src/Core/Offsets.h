#pragma once
#include "Config.h"
#include "Utils/Utils.h"

enum class WindowsVersion {
    Unknown,
    Win10_1507,
    Win10_1511,
    Win10_1607,
    Win10_1703,
    Win10_1709,
    Win10_1803,
    Win10_1809,
    Win10_1903,
    Win10_1909,
    Win10_2004,
    Win10_20H2,
    Win10_21H1,
    Win10_21H2,
    Win10_22H2,
    Win11_21H2,
    Win11_22H2,
    Win11_23H2,
    Win11_24H2
};

struct OSVersion {
    ULONG BuildNumber;
    WindowsVersion Version;
    const char* Name;
};

struct KThreadOffsets {
    ULONG InitialStack;
    ULONG StackBase;
    ULONG KernelStack;
    ULONG SystemBit;
    ULONG ApcQueueable;
    ULONG Process;
};

struct EThreadOffsets {
    ULONG Cid;
    ULONG CreateTime;
    ULONG KernelTime;
    ULONG UserTime;
    ULONG Teb;
    ULONG StartAddress;
};

struct EProcessOffsets {
    ULONG DirectoryTableBase;
    ULONG ThreadListHead;
    ULONG ActiveThreads;
};

struct SystemOffsets {
    KThreadOffsets KThread;
    EThreadOffsets EThread;
    EProcessOffsets EProcess;

    ULONG SystemBitFlag;
    ULONG ApcQueueableBit;

    ULONG ThreadListOffset;
    ULONG KThreadListOffset;
    ULONG StackRefOffset;
};

class Offsets {
public:
    static NTSTATUS Initialize();
    static const SystemOffsets& Get() { return s_CurrentOffsets; }
    static WindowsVersion GetVersion() { return s_CurrentVersion; }
    static const char* GetVersionName() { return s_VersionName; }
    static ULONG GetBuildNumber() { return s_BuildNumber; }

private:
    static WindowsVersion s_CurrentVersion;
    static SystemOffsets s_CurrentOffsets;
    static ULONG s_BuildNumber;
    static const char* s_VersionName;

    static NTSTATUS DetectWindowsVersion();
    static void PopulateOffsets();
    static ULONG FindThreadListOffset();
    static ULONG FindKThreadListOffset();
    static ULONG FindStackRefOffset();
};
