#include "MemoryManager.h"
#include "Core/Offsets.h"

MmCopyMemoryFn MemoryManager::s_MmCopyMemory = nullptr;
ULONG MemoryManager::s_DTBOffset = 0;
CacheEntry MemoryManager::s_Cache[CACHE_SIZE] = {};
KSPIN_LOCK MemoryManager::s_CacheLock = {};
BOOLEAN MemoryManager::s_Initialized = FALSE;

static UCHAR g_MdlPage[0x1000] = {};
static MDL g_MdlStorage = {};
static PMDL g_PreallocatedMdl = nullptr;
static KSPIN_LOCK g_MdlLock = 0;

NTSTATUS MemoryManager::Initialize() {
    if (s_Initialized) return STATUS_SUCCESS;

    s_MmCopyMemory = reinterpret_cast<MmCopyMemoryFn>(GetKernelExport(L"MmCopyMemory"));
    if (!s_MmCopyMemory) {
        LogError("MemoryManager", "MmCopyMemory not found", STATUS_NOT_FOUND);
        return STATUS_NOT_FOUND;
    }

    KeInitializeSpinLock(&s_CacheLock);
    KeInitializeSpinLock(&g_MdlLock);
    RtlZeroMemory(s_Cache, sizeof(s_Cache));

    RtlZeroMemory(&g_MdlStorage, sizeof(MDL));
    g_PreallocatedMdl = &g_MdlStorage;
    MmInitializeMdl(g_PreallocatedMdl, g_MdlPage, Page::Size);
    MmBuildMdlForNonPagedPool(g_PreallocatedMdl);

    const SystemOffsets& offsets = Offsets::Get();
    s_DTBOffset = offsets.EProcess.DirectoryTableBase;

    if (s_DTBOffset) {
        PEPROCESS sysProc = PsInitialSystemProcess;
        if (sysProc) {
            __try {
                PUCHAR dtbPtr = reinterpret_cast<PUCHAR>(sysProc) + s_DTBOffset;
                if (MmIsAddressValid(dtbPtr)) {
                    UINT64 cr3 = *reinterpret_cast<PUINT64>(dtbPtr) & Page::PhysMask;
                    if (cr3) {
                        LogSuccess("MemoryManager", "DTB offset verified");
                    }
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                LogWarning("MemoryManager", "DTB offset verification failed");
            }
        }
    }

    s_Initialized = TRUE;

    LogSuccess("MemoryManager", "Initialized");
    return STATUS_SUCCESS;
}

UINT64 MemoryManager::GetCR3(PEPROCESS Process) {
    if (!Process) return 0;

    __try {
        if (s_DTBOffset) {
            PUCHAR dtbPtr = reinterpret_cast<PUCHAR>(Process) + s_DTBOffset;
            if (MmIsAddressValid(dtbPtr)) {
                UINT64 cr3 = *reinterpret_cast<PUINT64>(dtbPtr) & Page::PhysMask;
                if (cr3) return cr3;
            }
        }

#if ENABLE_CR3_VIA_ATTACH
        KAPC_STATE apc;
        KeStackAttachProcess(Process, &apc);
        UINT64 cr3 = __readcr3() & Page::PhysMask;
        KeUnstackDetachProcess(&apc);
        return cr3;
#endif
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}

    return 0;
}

UINT64 MemoryManager::GetDirectoryBase(PEPROCESS Process) {
    if (!Process || !MmIsAddressValid(Process)) return 0;

    UINT64 cached = CacheLookup(reinterpret_cast<ULONG64>(Process));
    if (cached) return cached;

    UINT64 cr3 = GetCR3(Process);
    if (cr3) CacheStore(reinterpret_cast<ULONG64>(Process), cr3);

    return cr3;
}

UINT64 MemoryManager::ReadPhysical(UINT64 PhysAddr) {
    if (!s_MmCopyMemory) return 0;

    MM_COPY_ADDRESS src;
    src.PhysicalAddress.QuadPart = PhysAddr;

    UINT64 buffer = 0;
    SIZE_T bytes = 0;

    NTSTATUS status = s_MmCopyMemory(&buffer, src, sizeof(UINT64),
        MM_COPY_MEMORY_PHYSICAL, &bytes);

    return (NT_SUCCESS(status) && bytes == sizeof(UINT64)) ? buffer : 0;
}

UINT64 MemoryManager::TranslateVirtual(UINT64 VirtAddr, UINT64 DirBase) {
    if (!DirBase) return 0;

    UINT64 pageBase = VirtAddr & ~Page::Mask;
    UINT64 cachedPhys = CacheLookup(pageBase, DirBase);
    if (cachedPhys) return cachedPhys | (VirtAddr & Page::Mask);

    UINT64 dir = DirBase & Page::PhysMask;
    UINT64 indices[] = {
        (VirtAddr >> 39) & 0x1FF,
        (VirtAddr >> 30) & 0x1FF,
        (VirtAddr >> 21) & 0x1FF,
        (VirtAddr >> 12) & 0x1FF
    };

    UINT64 pml4e = ReadPhysical(dir + indices[0] * 8);
    if (!(pml4e & 1)) return 0;

    UINT64 pdpt = pml4e & Page::PhysMask;
    UINT64 pdpte = ReadPhysical(pdpt + indices[1] * 8);
    if (!(pdpte & 1)) return 0;
    if (pdpte & 0x80) {
        UINT64 page1gb = pdpte & 0x000FFFFFC0000000ULL;
        return page1gb | (VirtAddr & 0x3FFFFFFF);
    }

    UINT64 pd = pdpte & Page::PhysMask;
    UINT64 pde = ReadPhysical(pd + indices[2] * 8);
    if (!(pde & 1)) return 0;
    if (pde & 0x80) {
        UINT64 page2mb = pde & 0x000FFFFFFFE00000ULL;
        return page2mb | (VirtAddr & 0x1FFFFF);
    }

    UINT64 pt = pde & Page::PhysMask;
    UINT64 pte = ReadPhysical(pt + indices[3] * 8);
    if (!(pte & 1)) return 0;

    UINT64 page4kb = pte & Page::PhysMask;

    CacheStore(pageBase, page4kb, DirBase);

    return page4kb | (VirtAddr & Page::Mask);
}

NTSTATUS MemoryManager::Read(PEPROCESS Process, UINT64 Address, PVOID Buffer, SIZE_T Size) {
    if (!Buffer || !Size || !Process) return STATUS_INVALID_PARAMETER;

    UINT64 dirBase = GetDirectoryBase(Process);
    if (!dirBase) return STATUS_INVALID_ADDRESS;

    SIZE_T remaining = Size;
    SIZE_T offset = 0;
    PUCHAR dest = static_cast<PUCHAR>(Buffer);

    while (remaining > 0) {
        UINT64 physAddr = TranslateVirtual(Address + offset, dirBase);
        if (!physAddr) {
            UINT64 pageOff = (Address + offset) & Page::Mask;
            SIZE_T skip = Min(Page::Size - pageOff, remaining);
            RtlZeroMemory(dest + offset, skip);
            remaining -= skip;
            offset += skip;
            continue;
        }

        UINT64 pageOff = physAddr & Page::Mask;
        SIZE_T toRead = Min(Page::Size - pageOff, remaining);

        MM_COPY_ADDRESS src;
        src.PhysicalAddress.QuadPart = physAddr;
        SIZE_T bytesRead = 0;

        NTSTATUS status = s_MmCopyMemory(dest + offset, src, toRead,
            MM_COPY_MEMORY_PHYSICAL, &bytesRead);

        if (!NT_SUCCESS(status)) RtlZeroMemory(dest + offset, toRead);

        remaining -= toRead;
        offset += toRead;
    }

    return STATUS_SUCCESS;
}

NTSTATUS MemoryManager::Write(PEPROCESS Process, UINT64 Address, PVOID Buffer, SIZE_T Size) {
    if (!Buffer || !Size || !Process) return STATUS_INVALID_PARAMETER;

    UINT64 dirBase = GetDirectoryBase(Process);
    if (!dirBase) return STATUS_INVALID_ADDRESS;

    KIRQL irql;
    KeAcquireSpinLock(&g_MdlLock, &irql);

    PPFN_NUMBER pfnArray = MmGetMdlPfnArray(g_PreallocatedMdl);
    if (!pfnArray) {
        KeReleaseSpinLock(&g_MdlLock, irql);
        return STATUS_INTERNAL_ERROR;
    }

    PFN_NUMBER originalPfn = pfnArray[0];
    SIZE_T remaining = Size;
    SIZE_T offset = 0;
    PUCHAR src = static_cast<PUCHAR>(Buffer);
    NTSTATUS status = STATUS_SUCCESS;

    while (remaining > 0) {
        UINT64 physAddr = TranslateVirtual(Address + offset, dirBase);
        if (!physAddr) {
            status = STATUS_UNSUCCESSFUL;
            break;
        }

        UINT64 pageOff = physAddr & Page::Mask;
        SIZE_T toWrite = Min(Page::Size - pageOff, remaining);

        const CSHORT savedFlags = g_PreallocatedMdl->MdlFlags;
        PVOID savedMappedSystemVa = g_PreallocatedMdl->MappedSystemVa;

        pfnArray[0] = static_cast<PFN_NUMBER>(physAddr >> 12);
        g_PreallocatedMdl->MdlFlags = static_cast<CSHORT>(savedFlags & ~MDL_MAPPED_TO_SYSTEM_VA);

        __try {
            PVOID mapped = MmMapLockedPagesSpecifyCache(g_PreallocatedMdl, KernelMode,
                MmCached, NULL, FALSE, NormalPagePriority);
            if (mapped) {
                SecureMemoryCopy(static_cast<PUCHAR>(mapped) + pageOff, src + offset, toWrite);
                MmUnmapLockedPages(mapped, g_PreallocatedMdl);
            }
            else {
                status = STATUS_ACCESS_DENIED;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            status = STATUS_ACCESS_VIOLATION;
        }

        g_PreallocatedMdl->MdlFlags = savedFlags;
        g_PreallocatedMdl->MappedSystemVa = savedMappedSystemVa;
        pfnArray[0] = originalPfn;
        if (!NT_SUCCESS(status)) break;

        remaining -= toWrite;
        offset += toWrite;
    }

    SecureMemoryZero(g_MdlPage, Page::Size);
    KeReleaseSpinLock(&g_MdlLock, irql);

    return status;
}

UINT64 MemoryManager::CacheLookup(ULONG64 key, ULONG64 extra) {
    if (!s_Initialized) return 0;

    SIZE_T idx = HashKey(key, CACHE_SIZE);
    KIRQL irql;
    KeAcquireSpinLock(&s_CacheLock, &irql);

    UINT64 result = 0;
    CacheEntry* entry = &s_Cache[idx];

    if (entry->Valid && entry->Key == key && entry->Extra == extra) {
        if (!IsTimestampExpired(entry->Timestamp, CACHE_TTL_MS)) {
            result = entry->Value;
        }
        else {
            entry->Valid = FALSE;
        }
    }

    KeReleaseSpinLock(&s_CacheLock, irql);
    return result;
}

void MemoryManager::CacheStore(ULONG64 key, ULONG64 value, ULONG64 extra) {
    if (!s_Initialized) return;

    SIZE_T idx = HashKey(key, CACHE_SIZE);
    KIRQL irql;
    KeAcquireSpinLock(&s_CacheLock, &irql);

    CacheEntry* entry = &s_Cache[idx];
    entry->Key = key;
    entry->Value = value;
    entry->Extra = extra;
    KeQuerySystemTime(&entry->Timestamp);
    entry->Valid = TRUE;

    KeReleaseSpinLock(&s_CacheLock, irql);
}

void MemoryManager::FlushCache() {
    if (!s_Initialized) return;

    KIRQL irql;
    KeAcquireSpinLock(&s_CacheLock, &irql);
    RtlZeroMemory(s_Cache, sizeof(s_Cache));
    KeReleaseSpinLock(&s_CacheLock, irql);
}
