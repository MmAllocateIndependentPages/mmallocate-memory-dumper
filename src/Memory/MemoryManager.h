#pragma once
#include "Utils/Utils.h"

class MemoryManager {
public:
    static NTSTATUS Initialize();
    static UINT64 GetDirectoryBase(PEPROCESS Process);
    static NTSTATUS Read(PEPROCESS Process, UINT64 Address, PVOID Buffer, SIZE_T Size);
    static NTSTATUS Write(PEPROCESS Process, UINT64 Address, PVOID Buffer, SIZE_T Size);
    static void FlushCache();

private:
    static MmCopyMemoryFn s_MmCopyMemory;
    static ULONG s_DTBOffset;

    static CacheEntry s_Cache[CACHE_SIZE];
    static KSPIN_LOCK s_CacheLock;
    static BOOLEAN s_Initialized;

    static UINT64 CacheLookup(ULONG64 key, ULONG64 extra = 0);
    static void CacheStore(ULONG64 key, ULONG64 value, ULONG64 extra = 0);

    static UINT64 GetCR3(PEPROCESS Process);
    static UINT64 ReadPhysical(UINT64 PhysAddr);
    static UINT64 TranslateVirtual(UINT64 VirtAddr, UINT64 DirBase);
};
