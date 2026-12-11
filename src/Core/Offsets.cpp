#include "Offsets.h"

WindowsVersion Offsets::s_CurrentVersion = WindowsVersion::Unknown;
SystemOffsets Offsets::s_CurrentOffsets = {};
ULONG Offsets::s_BuildNumber = 0;
const char* Offsets::s_VersionName = "Unknown";

NTSTATUS Offsets::DetectWindowsVersion() {
    RTL_OSVERSIONINFOW versionInfo = {};
    versionInfo.dwOSVersionInfoSize = sizeof(RTL_OSVERSIONINFOW);

    NTSTATUS status = RtlGetVersion(&versionInfo);
    if (!NT_SUCCESS(status)) {
        LogError("Offsets", "Failed to get OS version", status);
        return status;
    }

    s_BuildNumber = versionInfo.dwBuildNumber;

    static const OSVersion versionMap[] = {
        { 10240, WindowsVersion::Win10_1507, "Windows 10 1507" },
        { 10586, WindowsVersion::Win10_1511, "Windows 10 1511" },
        { 14393, WindowsVersion::Win10_1607, "Windows 10 1607" },
        { 15063, WindowsVersion::Win10_1703, "Windows 10 1703" },
        { 16299, WindowsVersion::Win10_1709, "Windows 10 1709" },
        { 17134, WindowsVersion::Win10_1803, "Windows 10 1803" },
        { 17763, WindowsVersion::Win10_1809, "Windows 10 1809" },
        { 18362, WindowsVersion::Win10_1903, "Windows 10 1903" },
        { 18363, WindowsVersion::Win10_1909, "Windows 10 1909" },
        { 19041, WindowsVersion::Win10_2004, "Windows 10 2004" },
        { 19042, WindowsVersion::Win10_20H2, "Windows 10 20H2" },
        { 19043, WindowsVersion::Win10_21H1, "Windows 10 21H1" },
        { 19044, WindowsVersion::Win10_21H2, "Windows 10 21H2" },
        { 19045, WindowsVersion::Win10_22H2, "Windows 10 22H2" },
        { 22000, WindowsVersion::Win11_21H2, "Windows 11 21H2" },
        { 22621, WindowsVersion::Win11_22H2, "Windows 11 22H2" },
        { 22631, WindowsVersion::Win11_23H2, "Windows 11 23H2" },
        { 26100, WindowsVersion::Win11_24H2, "Windows 11 24H2" }
    };

    s_CurrentVersion = WindowsVersion::Unknown;
    for (SIZE_T i = 0; i < ARRAYSIZE(versionMap); i++) {
        if (s_BuildNumber >= versionMap[i].BuildNumber) {
            s_CurrentVersion = versionMap[i].Version;
            s_VersionName = versionMap[i].Name;
        }
        else {
            break;
        }
    }

    if (s_BuildNumber >= 26100) {
        s_CurrentVersion = WindowsVersion::Win11_24H2;
        s_VersionName = "Windows 11 24H2+";
    }

    if (s_CurrentVersion == WindowsVersion::Unknown) {
        LogError("Offsets", "Unknown Windows version", STATUS_NOT_SUPPORTED);
        return STATUS_NOT_SUPPORTED;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[Offsets] Detected: %s (Build %u)\n", s_VersionName, s_BuildNumber);

    return STATUS_SUCCESS;
}

void Offsets::PopulateOffsets() {
    s_CurrentOffsets = {};

    s_CurrentOffsets.SystemBitFlag = 0x10;
    s_CurrentOffsets.ApcQueueableBit = 0x01;

    switch (s_CurrentVersion) {
    case WindowsVersion::Win10_1507:
    case WindowsVersion::Win10_1511:
    case WindowsVersion::Win10_1607:
        s_CurrentOffsets.KThread.InitialStack = 0x28;
        s_CurrentOffsets.KThread.StackBase = 0x30;
        s_CurrentOffsets.KThread.KernelStack = 0x58;
        s_CurrentOffsets.KThread.SystemBit = 0x6E;
        s_CurrentOffsets.KThread.ApcQueueable = 0x6E;
        s_CurrentOffsets.KThread.Process = 0x220;
        s_CurrentOffsets.EThread.Cid = 0x3B8;
        s_CurrentOffsets.EThread.CreateTime = 0x3D0;
        s_CurrentOffsets.EThread.KernelTime = 0x180;
        s_CurrentOffsets.EThread.UserTime = 0x188;
        s_CurrentOffsets.EThread.Teb = 0xB8;
        s_CurrentOffsets.EThread.StartAddress = 0x620;
        s_CurrentOffsets.EProcess.DirectoryTableBase = 0x28;
        s_CurrentOffsets.EProcess.ThreadListHead = 0x488;
        s_CurrentOffsets.EProcess.ActiveThreads = 0x498;
        break;

    case WindowsVersion::Win10_1703:
    case WindowsVersion::Win10_1709:
        s_CurrentOffsets.KThread.InitialStack = 0x28;
        s_CurrentOffsets.KThread.StackBase = 0x30;
        s_CurrentOffsets.KThread.KernelStack = 0x58;
        s_CurrentOffsets.KThread.SystemBit = 0x72;
        s_CurrentOffsets.KThread.ApcQueueable = 0x72;
        s_CurrentOffsets.KThread.Process = 0x220;
        s_CurrentOffsets.EThread.Cid = 0x3E0;
        s_CurrentOffsets.EThread.CreateTime = 0x3F8;
        s_CurrentOffsets.EThread.KernelTime = 0x188;
        s_CurrentOffsets.EThread.UserTime = 0x190;
        s_CurrentOffsets.EThread.Teb = 0xB8;
        s_CurrentOffsets.EThread.StartAddress = 0x648;
        s_CurrentOffsets.EProcess.DirectoryTableBase = 0x28;
        s_CurrentOffsets.EProcess.ThreadListHead = 0x5E0;
        s_CurrentOffsets.EProcess.ActiveThreads = 0x5F0;
        break;

    case WindowsVersion::Win10_1803:
    case WindowsVersion::Win10_1809:
        s_CurrentOffsets.KThread.InitialStack = 0x28;
        s_CurrentOffsets.KThread.StackBase = 0x30;
        s_CurrentOffsets.KThread.KernelStack = 0x58;
        s_CurrentOffsets.KThread.SystemBit = 0x72;
        s_CurrentOffsets.KThread.ApcQueueable = 0x72;
        s_CurrentOffsets.KThread.Process = 0x220;
        s_CurrentOffsets.EThread.Cid = 0x3E8;
        s_CurrentOffsets.EThread.CreateTime = 0x400;
        s_CurrentOffsets.EThread.KernelTime = 0x190;
        s_CurrentOffsets.EThread.UserTime = 0x198;
        s_CurrentOffsets.EThread.Teb = 0xB8;
        s_CurrentOffsets.EThread.StartAddress = 0x650;
        s_CurrentOffsets.EProcess.DirectoryTableBase = 0x28;
        s_CurrentOffsets.EProcess.ThreadListHead = 0x5E8;
        s_CurrentOffsets.EProcess.ActiveThreads = 0x5F8;
        break;

    case WindowsVersion::Win10_1903:
    case WindowsVersion::Win10_1909:
        s_CurrentOffsets.KThread.InitialStack = 0x28;
        s_CurrentOffsets.KThread.StackBase = 0x30;
        s_CurrentOffsets.KThread.KernelStack = 0x58;
        s_CurrentOffsets.KThread.SystemBit = 0x74;
        s_CurrentOffsets.KThread.ApcQueueable = 0x74;
        s_CurrentOffsets.KThread.Process = 0x220;
        s_CurrentOffsets.EThread.Cid = 0x448;
        s_CurrentOffsets.EThread.CreateTime = 0x460;
        s_CurrentOffsets.EThread.KernelTime = 0x1A0;
        s_CurrentOffsets.EThread.UserTime = 0x1A8;
        s_CurrentOffsets.EThread.Teb = 0xB8;
        s_CurrentOffsets.EThread.StartAddress = 0x6B0;
        s_CurrentOffsets.EProcess.DirectoryTableBase = 0x28;
        s_CurrentOffsets.EProcess.ThreadListHead = 0x5E0;
        s_CurrentOffsets.EProcess.ActiveThreads = 0x5F0;
        break;

    case WindowsVersion::Win10_2004:
    case WindowsVersion::Win10_20H2:
    case WindowsVersion::Win10_21H1:
    case WindowsVersion::Win10_21H2:
    case WindowsVersion::Win10_22H2:
        s_CurrentOffsets.KThread.InitialStack = 0x28;
        s_CurrentOffsets.KThread.StackBase = 0x30;
        s_CurrentOffsets.KThread.KernelStack = 0x58;
        s_CurrentOffsets.KThread.SystemBit = 0x74;
        s_CurrentOffsets.KThread.ApcQueueable = 0x74;
        s_CurrentOffsets.KThread.Process = 0x220;
        s_CurrentOffsets.EThread.Cid = 0x478;
        s_CurrentOffsets.EThread.CreateTime = 0x490;
        s_CurrentOffsets.EThread.KernelTime = 0x1A0;
        s_CurrentOffsets.EThread.UserTime = 0x1A8;
        s_CurrentOffsets.EThread.Teb = 0xB8;
        s_CurrentOffsets.EThread.StartAddress = 0x6C0;
        s_CurrentOffsets.EProcess.DirectoryTableBase = 0x28;
        s_CurrentOffsets.EProcess.ThreadListHead = 0x5E0;
        s_CurrentOffsets.EProcess.ActiveThreads = 0x5F0;
        break;

    case WindowsVersion::Win11_21H2:
        s_CurrentOffsets.KThread.InitialStack = 0x28;
        s_CurrentOffsets.KThread.StackBase = 0x30;
        s_CurrentOffsets.KThread.KernelStack = 0x58;
        s_CurrentOffsets.KThread.SystemBit = 0x74;
        s_CurrentOffsets.KThread.ApcQueueable = 0x74;
        s_CurrentOffsets.KThread.Process = 0x220;
        s_CurrentOffsets.EThread.Cid = 0x478;
        s_CurrentOffsets.EThread.CreateTime = 0x490;
        s_CurrentOffsets.EThread.KernelTime = 0x1A0;
        s_CurrentOffsets.EThread.UserTime = 0x1A8;
        s_CurrentOffsets.EThread.Teb = 0xB8;
        s_CurrentOffsets.EThread.StartAddress = 0x6B8;
        s_CurrentOffsets.EProcess.DirectoryTableBase = 0x28;
        s_CurrentOffsets.EProcess.ThreadListHead = 0x5E0;
        s_CurrentOffsets.EProcess.ActiveThreads = 0x5F0;
        break;

    case WindowsVersion::Win11_22H2:
        s_CurrentOffsets.KThread.InitialStack = 0x28;
        s_CurrentOffsets.KThread.StackBase = 0x30;
        s_CurrentOffsets.KThread.KernelStack = 0x58;
        s_CurrentOffsets.KThread.SystemBit = 0x74;
        s_CurrentOffsets.KThread.ApcQueueable = 0x74;
        s_CurrentOffsets.KThread.Process = 0x220;
        s_CurrentOffsets.EThread.Cid = 0x478;
        s_CurrentOffsets.EThread.CreateTime = 0x490;
        s_CurrentOffsets.EThread.KernelTime = 0x1A0;
        s_CurrentOffsets.EThread.UserTime = 0x1A8;
        s_CurrentOffsets.EThread.Teb = 0xB8;
        s_CurrentOffsets.EThread.StartAddress = 0x6B0;
        s_CurrentOffsets.EProcess.DirectoryTableBase = 0x28;
        s_CurrentOffsets.EProcess.ThreadListHead = 0x5E0;
        s_CurrentOffsets.EProcess.ActiveThreads = 0x5F0;
        break;

    case WindowsVersion::Win11_23H2:
        s_CurrentOffsets.KThread.InitialStack = 0x30;
        s_CurrentOffsets.KThread.StackBase = 0x38;
        s_CurrentOffsets.KThread.KernelStack = 0x58;
        s_CurrentOffsets.KThread.SystemBit = 0x74;
        s_CurrentOffsets.KThread.ApcQueueable = 0x74;
        s_CurrentOffsets.KThread.Process = 0x220;
        s_CurrentOffsets.EThread.Cid = 0x478;
        s_CurrentOffsets.EThread.CreateTime = 0x490;
        s_CurrentOffsets.EThread.KernelTime = 0x1A0;
        s_CurrentOffsets.EThread.UserTime = 0x1A8;
        s_CurrentOffsets.EThread.Teb = 0xB8;
        s_CurrentOffsets.EThread.StartAddress = 0x6B8;
        s_CurrentOffsets.EProcess.DirectoryTableBase = 0x28;
        s_CurrentOffsets.EProcess.ThreadListHead = 0x5E0;
        s_CurrentOffsets.EProcess.ActiveThreads = 0x5F0;
        break;

    case WindowsVersion::Win11_24H2:
    default:
        s_CurrentOffsets.KThread.InitialStack = 0x30;
        s_CurrentOffsets.KThread.StackBase = 0x38;
        s_CurrentOffsets.KThread.KernelStack = 0x58;
        s_CurrentOffsets.KThread.SystemBit = 0x74;
        s_CurrentOffsets.KThread.ApcQueueable = 0x74;
        s_CurrentOffsets.KThread.Process = 0x220;
        s_CurrentOffsets.EThread.Cid = 0x478;
        s_CurrentOffsets.EThread.CreateTime = 0x490;
        s_CurrentOffsets.EThread.KernelTime = 0x1A0;
        s_CurrentOffsets.EThread.UserTime = 0x1A8;
        s_CurrentOffsets.EThread.Teb = 0xB8;
        s_CurrentOffsets.EThread.StartAddress = 0x6C0;
        s_CurrentOffsets.EProcess.DirectoryTableBase = 0x28;
        s_CurrentOffsets.EProcess.ThreadListHead = 0x5E0;
        s_CurrentOffsets.EProcess.ActiveThreads = 0x5F0;
        break;
    }

    LogSuccess("Offsets", "Static offsets populated");
}

ULONG Offsets::FindThreadListOffset() {
    ULONG knownOffsets[] = {
        0x708, 0x700, 0x6F8, 0x6F0, 0x6E8, 0x6B8, 0x6C0, 0x6A8,
        0x690, 0x688, 0x680, 0x678, 0x670
    };

    __try {
        PETHREAD currentThread = PsGetCurrentThread();
        if (!currentThread || !MmIsAddressValid(currentThread)) return 0;

        for (SIZE_T i = 0; i < ARRAYSIZE(knownOffsets); i++) {
            PLIST_ENTRY entry = reinterpret_cast<PLIST_ENTRY>(
                reinterpret_cast<PUCHAR>(currentThread) + knownOffsets[i]);

            if (!MmIsAddressValid(entry) || !MmIsAddressValid(entry->Flink) ||
                !MmIsAddressValid(entry->Blink)) continue;

            PLIST_ENTRY flink = entry->Flink;
            PLIST_ENTRY blink = entry->Blink;

            if (flink != entry && blink != entry &&
                MmIsAddressValid(flink) && flink->Blink == entry &&
                MmIsAddressValid(blink) && blink->Flink == entry) {

                int count = 0;
                PLIST_ENTRY current = flink;
                for (int j = 0; j < 100 && current != entry; j++) {
                    if (!MmIsAddressValid(current)) break;
                    count++;
                    if (count >= 2) {
                        LogSuccess("Offsets", "ThreadListOffset found (known)");
                        return knownOffsets[i];
                    }
                    current = current->Flink;
                    if (!MmIsAddressValid(current)) break;
                }
            }
        }

        LogWarning("Offsets", "Using pattern search for ThreadListOffset");
        for (ULONG offset = 0x480; offset < 0x800; offset += 8) {
            PLIST_ENTRY entry = reinterpret_cast<PLIST_ENTRY>(
                reinterpret_cast<PUCHAR>(currentThread) + offset);

            if (!MmIsAddressValid(entry) || !MmIsAddressValid(entry->Flink) ||
                !MmIsAddressValid(entry->Blink)) continue;

            PLIST_ENTRY flink = entry->Flink;
            PLIST_ENTRY blink = entry->Blink;

            if (flink != entry && blink != entry &&
                MmIsAddressValid(flink) && flink->Blink == entry &&
                MmIsAddressValid(blink) && blink->Flink == entry) {

                int count = 0;
                PLIST_ENTRY current = flink;
                for (int j = 0; j < 100 && current != entry; j++) {
                    if (!MmIsAddressValid(current)) break;
                    count++;
                    if (count >= 2) {
                        LogSuccess("Offsets", "ThreadListOffset found (pattern)");
                        return offset;
                    }
                    current = current->Flink;
                    if (!MmIsAddressValid(current)) break;
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}

    return 0;
}

ULONG Offsets::FindKThreadListOffset() {
    ULONG knownOffsets[] = {
        0x2F8, 0x300, 0x2F0, 0x2E8, 0x2E0, 0x2D8, 0x2D0
    };

    __try {
        PETHREAD currentThread = PsGetCurrentThread();
        if (!currentThread || !MmIsAddressValid(currentThread)) return 0;

        for (SIZE_T i = 0; i < ARRAYSIZE(knownOffsets); i++) {
            PLIST_ENTRY entry = reinterpret_cast<PLIST_ENTRY>(
                reinterpret_cast<PUCHAR>(currentThread) + knownOffsets[i]);

            if (!MmIsAddressValid(entry) || !MmIsAddressValid(entry->Flink) ||
                !MmIsAddressValid(entry->Blink)) continue;

            PLIST_ENTRY flink = entry->Flink;
            PLIST_ENTRY blink = entry->Blink;

            if (flink != entry && blink != entry &&
                MmIsAddressValid(flink) && flink->Blink == entry &&
                MmIsAddressValid(blink) && blink->Flink == entry &&
                s_CurrentOffsets.ThreadListOffset &&
                knownOffsets[i] != s_CurrentOffsets.ThreadListOffset) {
                return knownOffsets[i];
            }
        }

        for (ULONG offset = 0x200; offset < 0x400; offset += 8) {
            if (offset == s_CurrentOffsets.ThreadListOffset) continue;

            PLIST_ENTRY entry = reinterpret_cast<PLIST_ENTRY>(
                reinterpret_cast<PUCHAR>(currentThread) + offset);

            if (!MmIsAddressValid(entry) || !MmIsAddressValid(entry->Flink) ||
                !MmIsAddressValid(entry->Blink)) continue;

            PLIST_ENTRY flink = entry->Flink;
            PLIST_ENTRY blink = entry->Blink;

            if (flink != entry && blink != entry &&
                MmIsAddressValid(flink) && flink->Blink == entry &&
                MmIsAddressValid(blink) && blink->Flink == entry) {

                int count = 0;
                PLIST_ENTRY current = flink;
                for (int j = 0; j < 50 && current != entry; j++) {
                    if (!MmIsAddressValid(current)) break;
                    count++;
                    if (count >= 2) return offset;
                    current = current->Flink;
                    if (!MmIsAddressValid(current)) break;
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}

    return 0;
}

ULONG Offsets::FindStackRefOffset() {
    switch (s_CurrentVersion) {
    case WindowsVersion::Win10_1507:
    case WindowsVersion::Win10_1511:
    case WindowsVersion::Win10_1607:
        return 0x2B8;

    case WindowsVersion::Win10_1703:
    case WindowsVersion::Win10_1709:
    case WindowsVersion::Win10_1803:
    case WindowsVersion::Win10_1809:
        return 0x2C0;

    case WindowsVersion::Win10_1903:
    case WindowsVersion::Win10_1909:
    case WindowsVersion::Win10_2004:
    case WindowsVersion::Win10_20H2:
    case WindowsVersion::Win10_21H1:
    case WindowsVersion::Win10_21H2:
    case WindowsVersion::Win10_22H2:
        return 0x2C0;

    case WindowsVersion::Win11_21H2:
    case WindowsVersion::Win11_22H2:
    case WindowsVersion::Win11_23H2:
    case WindowsVersion::Win11_24H2:
    default:
        return 0x2C8;
    }
}

NTSTATUS Offsets::Initialize() {
    LogInfo("Offsets", "Initializing OS detection and offsets");

    NTSTATUS status = DetectWindowsVersion();
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PopulateOffsets();

    s_CurrentOffsets.ThreadListOffset = FindThreadListOffset();
    s_CurrentOffsets.KThreadListOffset = FindKThreadListOffset();
    s_CurrentOffsets.StackRefOffset = FindStackRefOffset();

    if (!s_CurrentOffsets.ThreadListOffset) {
        LogWarning("Offsets", "ThreadListOffset not found - hiding may be limited");
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[Offsets] KThread.InitialStack: 0x%X\n", s_CurrentOffsets.KThread.InitialStack);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[Offsets] KThread.StackBase: 0x%X\n", s_CurrentOffsets.KThread.StackBase);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[Offsets] KThread.KernelStack: 0x%X\n", s_CurrentOffsets.KThread.KernelStack);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[Offsets] StackRefOffset: 0x%X\n", s_CurrentOffsets.StackRefOffset);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[Offsets] ThreadListOffset: 0x%X\n", s_CurrentOffsets.ThreadListOffset);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[Offsets] KThreadListOffset: 0x%X\n", s_CurrentOffsets.KThreadListOffset);

    LogSuccess("Offsets", "Initialization complete");
    return STATUS_SUCCESS;
}
