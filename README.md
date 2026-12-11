# mmallocate memory dumper

kernel memory dumper for windows. maps a driver via kdmapper that reads process memory through physical page table walks (CR3-based), then reconstructs valid PE files from the live in-memory image. captures the unpacked/decrypted state of a running process, so runtime protections are already resolved in the dump.

made for dynamic analysis of packed binaries and crackmes. if you need to see what a binary looks like after it unpacks itself in memory, this does that.

## features

- **physical memory reads** – reads through CR3 page table walks using MmCopyMemory, no usermode APIs
- **pe reconstruction** – rebuilds valid PE files from memory with proper section alignment, import tables, and headers
- **section filtering** – detects and drops empty/ciphertext sections, zeros encrypted pages
- **chunk-based dumping** – dumps large images in chunks with hole tracking for unreadable pages
- **multi-module** – dumps the main image plus all loaded DLLs (optionally filtering out windows system DLLs)
- **suspend/resume** – optionally suspends the target process during dump for a consistent snapshot
- **imgui gui** – dark themed dx11 gui with process input, output folder, options, and color-coded log
- **manually mapped** – driver is loaded via kdmapper with no registry footprint, only imports ntoskrnl

## how to use

1. grab `kdmapper.exe`, `mmallocate.sys`, and `mmallocate.exe` from [releases](../../releases)
2. run as admin:
```
kdmapper.exe mmallocate.sys
mmallocate.exe
```
3. type the target process name (e.g. `crackme.exe`) and hit dump
4. output goes to `<process>_dump/` next to the exe

or build it yourself:

1. install visual studio with C++ and the WDK
2. run `build.cmd` – builds the driver and gui, copies both to `release/`

## how it works

- kdmapper loads `mmallocate.sys` into kernel memory using the intel vulnerable driver (iqvw64e.sys)
- the driver creates a system thread that polls for a client process
- client allocates a comm buffer at a fixed virtual address (`0x50000000`) and writes a handshake magic
- driver finds the client by enumerating processes via `ZwQuerySystemInformation`, then reads the magic through physical memory (`MemoryManager::Read`) to confirm
- once connected, the driver attaches to the client's address space via `KeStackAttachProcess` and communicates through the shared buffer
- dump requests read the target's memory through physical page table walks (CR3 → PML4 → PDPT → PD → PT → physical page)
- the client rebuilds each module into a valid PE: parses headers, reads sections in chunks, filters ciphertext pages, and writes the reconstructed binary

## project structure

```
src/
  client/
    gui_main.cpp          – imgui dx11 gui
    main.cpp              – console client
    DumpClient.h          – client-side comm buffer + driver rpc
    PeRebuild.h           – pe parsing, section filtering, reconstruction
  driver/
    DumpEntry.cpp          – driver entry, worker thread
    DumpComms.cpp/.h       – process discovery, attach/detach
    DumpConfig.h           – host name, timing constants
    DumpOperations.cpp/.h  – packet handler (read, dump, suspend, modules)
    DumpProtocol.h         – dump-specific operation types
  Memory/
    MemoryManager.cpp/.h   – physical memory r/w, page table walking, dtb cache
    ProcessInfo.cpp/.h     – process lookup via ZwQuerySystemInformation
  Core/
    Offsets.cpp/.h         – windows version detection, eprocess/kthread offsets
    Config.h               – target process config
    Types.h                – shared type definitions
  Shared/
    Protocol.h             – comm packet struct, operation types
  Utils/
    Utils.h                – kernel utility macros
build.cmd                  – builds everything
mmallocate.vcxproj         – wdk driver project
```

## disclaimer

for educational and research purposes only. use at your own risk.
