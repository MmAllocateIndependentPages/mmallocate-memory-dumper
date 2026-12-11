#include <Windows.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "DumpClient.h"
#include "PeRebuild.h"

namespace {

DumpClient* g_Client = nullptr;
uint64_t g_Suspended = 0;
FILE* g_Log = nullptr;
bool g_KeepRaw = false;

void Log(const char* format, ...)
{
    char line[1024];
    va_list arguments;
    va_start(arguments, format);
    _vsnprintf_s(line, sizeof(line), _TRUNCATE, format, arguments);
    va_end(arguments);

    SYSTEMTIME now;
    GetLocalTime(&now);

    std::printf("%s\n", line);
    if (g_Log) {
        std::fprintf(g_Log, "[%02d:%02d:%02d] %s\n", now.wHour, now.wMinute, now.wSecond, line);
        std::fflush(g_Log);
    }
}

BOOL WINAPI OnConsoleEvent(DWORD)
{
    if (g_Client && g_Suspended) {
        g_Client->Resume(g_Suspended);
        g_Suspended = 0;
        Log("resumed pid %llu", static_cast<unsigned long long>(g_Suspended));
    }
    return FALSE;
}

struct ResumeGuard
{
    bool armed = false;

    void Release()
    {
        if (armed && g_Client && g_Suspended) {
            g_Client->Resume(g_Suspended);
            g_Suspended = 0;
        }
        armed = false;
    }

    ~ResumeGuard() { Release(); }
};

std::string Narrow(const WCHAR* wide, size_t capacity)
{
    size_t length = 0;
    while (length < capacity && wide[length]) ++length;
    if (!length) return {};

    const int size = WideCharToMultiByte(CP_UTF8, 0, wide, static_cast<int>(length), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};

    std::string out(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, static_cast<int>(length), out.data(), size, nullptr, nullptr);
    return out;
}

bool StartsWithNoCase(const std::string& value, const std::string& prefix)
{
    if (value.size() < prefix.size()) return false;
    for (size_t index = 0; index < prefix.size(); ++index) {
        if (tolower(static_cast<unsigned char>(value[index])) !=
            tolower(static_cast<unsigned char>(prefix[index]))) return false;
    }
    return true;
}

bool DumpModule(DumpClient& client, uint64_t pid, uint64_t base, const std::string& folder, const std::string& name)
{
    std::vector<uint8_t> headers(0x1000, 0);
    if (!client.ReadMemory(pid, base, headers.data(), headers.size())) {
        Log("  %-28s headers could not be read", name.c_str());
        return false;
    }

    pe::Layout layout;
    if (!pe::Parse(headers, layout)) {
        Log("  %-28s not a PE32+ image", name.c_str());
        return false;
    }

    std::vector<std::vector<uint8_t>> bodies;
    std::vector<bool> keep;
    std::vector<std::string> reasons;
    std::vector<uint8_t> scratch(kDumpChunkBytes);
    std::vector<uint64_t> holes(kDumpHoleWords, 0);

    const std::string rawPath = folder + "\\" + name + ".raw";
    HANDLE raw = CreateFileA(rawPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    uint64_t unreadable = 0;
    uint64_t readPages = 0;
    uint64_t zeroedPages = 0;

    for (const pe::Section& section : layout.sections) {
        const uint64_t bytes = section.virtualSize ? section.virtualSize : section.rawSize;
        std::vector<uint8_t> body(static_cast<size_t>(bytes), 0);

        uint64_t done = 0;
        bool aborted = false;

        while (done < bytes) {
            uint64_t size = bytes - done;
            if (size > kDumpChunkBytes) size = kDumpChunkBytes;

            const uint64_t asked = (size + kDumpPageBytes - 1) & ~(kDumpPageBytes - 1);

            if (!client.DumpChunk(pid, base + section.va + done, scratch.data(), asked, holes.data())) {
                aborted = true;
                break;
            }

            const uint64_t taken = (size < asked) ? size : asked;
            std::memcpy(body.data() + done, scratch.data(), static_cast<size_t>(taken));

            for (uint64_t page = 0; page < asked / kDumpPageBytes; ++page) {
                ++readPages;
                if (holes[page / 64] & (1ULL << (page % 64))) ++unreadable;
            }

            done += taken;
        }

        if (aborted) {
            if (raw != INVALID_HANDLE_VALUE) CloseHandle(raw);
            Log("  %-28s the driver stopped answering inside %s", name.c_str(), section.name);
            return false;
        }

        if (raw != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER at = {};
            at.QuadPart = section.va;
            if (SetFilePointerEx(raw, at, nullptr, FILE_BEGIN)) {
                DWORD wrote = 0;
                WriteFile(raw, body.data(), static_cast<DWORD>(body.size()), &wrote, nullptr);
            }
        }

        uint64_t zeroed = 0;
        pe::ZeroCipherPages(body, zeroed);
        zeroedPages += zeroed;

        std::string why;
        keep.push_back(pe::Keep(section, body, why));
        reasons.push_back(why);
        bodies.push_back(std::move(body));
    }

    std::vector<uint8_t> rebuilt;
    if (!pe::Rebuild(headers, layout, bodies, keep, rebuilt)) {
        if (raw != INVALID_HANDLE_VALUE) CloseHandle(raw);
        Log("  %-28s the image could not be rebuilt", name.c_str());
        return false;
    }

    const std::string path = folder + "\\" + name;
    HANDLE file = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    if (file == INVALID_HANDLE_VALUE) {
        if (raw != INVALID_HANDLE_VALUE) CloseHandle(raw);
        Log("  %-28s cannot write %s (error %lu)", name.c_str(), path.c_str(), GetLastError());
        return false;
    }

    DWORD written = 0;
    const BOOL wrote = WriteFile(file, rebuilt.data(), static_cast<DWORD>(rebuilt.size()), &written, nullptr);
    CloseHandle(file);

    if (!wrote || written != rebuilt.size()) {
        if (raw != INVALID_HANDLE_VALUE) CloseHandle(raw);
        Log("  %-28s the write was short", name.c_str());
        return false;
    }

    std::string kept;
    std::string dropped;

    for (size_t index = 0; index < layout.sections.size(); ++index) {
        std::string& where = keep[index] ? kept : dropped;
        if (!where.empty()) where += ", ";
        where += layout.sections[index].name;
    }

    const std::string droppedNote = dropped.empty() ? std::string() : ("  dropped: " + dropped);

    Log("  %-28s %7.2f MB  %5.1f%% unreadable  kept: %s%s", name.c_str(), rebuilt.size() / 1048576.0,
        readPages ? (100.0 * unreadable / readPages) : 0.0, kept.c_str(), droppedNote.c_str());

    for (size_t index = 0; index < layout.sections.size(); ++index) {
        if (!keep[index]) Log("       %-10s %s", layout.sections[index].name, reasons[index].c_str());
    }

    if (zeroedPages) {
        Log("       %llu ciphertext page(s) zeroed (%.1f MB) - still packed when it was dumped",
            static_cast<unsigned long long>(zeroedPages), zeroedPages * kDumpPageBytes / 1048576.0);
    }

    if (raw != INVALID_HANDLE_VALUE) {
        CloseHandle(raw);

        if (!g_KeepRaw && zeroedPages == 0 && dropped.empty()) DeleteFileA(rawPath.c_str());
        else Log("       %s kept (image as read, flat)", rawPath.c_str());
    }

    return true;
}

void Usage()
{
    std::printf(
        "mmallocate - controls mmallocate.sys\n"
        "\n"
        "  map mmallocate.sys first (kdmapper mmallocate.sys), then run this.\n"
        "\n"
        "  mmallocate.exe [process.exe] [options]\n"
        "\n"
        "    --module <name>   dump only this module\n"
        "    --out <folder>    where the files go (default: next to this exe)\n"
        "    --all             include modules loaded from the Windows directory\n"
        "    --no-suspend      do not freeze the target while reading\n"
        "    --raw             keep <module>.raw even when nothing was left out\n"
        "    --list            list the target's modules and stop\n"
        "\n"
        "  With no process name it asks for one.\n");
}

}

int main(int argc, char** argv)
{
    std::string process;
    std::string folder;
    std::string onlyModule;
    bool includeWindows = false;
    bool suspend = true;
    bool listOnly = false;

    for (int index = 1; index < argc; ++index) {
        const std::string argument = argv[index];

        if (argument == "--help" || argument == "-h") { Usage(); return 0; }
        else if (argument == "--all") includeWindows = true;
        else if (argument == "--no-suspend") suspend = false;
        else if (argument == "--list") listOnly = true;
        else if (argument == "--raw") g_KeepRaw = true;
        else if (argument == "--module" && index + 1 < argc) onlyModule = argv[++index];
        else if (argument == "--out" && index + 1 < argc) folder = argv[++index];
        else if (!argument.empty() && argument[0] != '-') process = argument;
        else { Usage(); return 1; }
    }

    if (folder.empty()) {
        char modulePath[MAX_PATH] = {};
        GetModuleFileNameA(nullptr, modulePath, MAX_PATH);
        folder = modulePath;
        folder = folder.substr(0, folder.find_last_of('\\'));
    }

    std::printf("mmallocate - talks to mmallocate.sys, which must already be mapped\n\n");

    DumpClient client;
    g_Client = &client;
    SetConsoleCtrlHandler(OnConsoleEvent, TRUE);

    if (!client.Initialize()) {
        std::printf("the driver is not answering at 0x%llX.\n", static_cast<unsigned long long>(COMM_BUFFER_ADDRESS));
        std::printf("  map mmallocate.sys first:  kdmapper.exe mmallocate.sys\n");
        return 1;
    }

    Log("driver attached");

    for (;;) {
        if (process.empty()) {
            std::printf("\nprocess to dump (e.g. cs2.exe), or an empty line to quit: ");
            if (!std::getline(std::cin, process) || process.empty()) break;
        }

        std::wstring wide(process.begin(), process.end());
        const uint64_t pid = client.GetProcessIdByName(wide.c_str());

        if (!pid) {
            Log("no process called %s - is it running?", process.c_str());
            process.clear();
            continue;
        }

        DumpTargetInfo target{};
        if (!client.QueryTarget(pid, target) || target.Base == 0) {
            Log("pid %llu found but its image base did not read - try again in a moment",
                static_cast<unsigned long long>(pid));
            process.clear();
            continue;
        }

        const std::vector<DumpModuleInfo> modules = client.QueryModules(pid);

        char windowsDirectory[MAX_PATH] = {};
        GetWindowsDirectoryA(windowsDirectory, MAX_PATH);
        std::string windows = windowsDirectory;
        windows += "\\";

        struct Wanted { uint64_t base; uint32_t sizeOfImage; std::string name; std::string path; };
        std::vector<Wanted> wanted;

        wanted.push_back({ target.Base, static_cast<uint32_t>(target.SizeOfImage), process,
                           std::string("main image") });

        size_t skipped = 0;
        for (const DumpModuleInfo& module : modules) {
            const std::string name = Narrow(module.Name, 64);
            const std::string path = Narrow(module.Path, 260);

            if (!module.SizeOfImage || name.empty() || module.Base == target.Base) continue;

            if (!includeWindows && !path.empty() && StartsWithNoCase(path, windows)) { ++skipped; continue; }
            if (!onlyModule.empty() && name != onlyModule) { ++skipped; continue; }

            wanted.push_back({ module.Base, module.SizeOfImage, name, path });
        }

        Log("%s: pid %llu, %zu module(s) loaded, %zu selected%s", process.c_str(),
            static_cast<unsigned long long>(pid), modules.size(), wanted.size(),
            skipped ? " (the rest skipped)" : "");

        for (const Wanted& module : wanted) {
            Log("  %-28s %9.2f MB  %s", module.name.c_str(), module.sizeOfImage / 1048576.0, module.path.c_str());
        }

        if (listOnly) {
            break;
        }

        const std::string output = folder + "\\" + process + "_dump";
        CreateDirectoryA(output.c_str(), nullptr);

        const std::string logPath = folder + "\\" + process + ".dump.log";
        if (!g_Log) g_Log = fopen(logPath.c_str(), "w");

        if (suspend) {
            if (!client.Suspend(pid)) {
                Log("could not suspend pid %llu - refusing to dump a moving target",
                    static_cast<unsigned long long>(pid));
                process.clear();
                continue;
            }
            g_Suspended = pid;
        }

        ResumeGuard guard{ suspend };
        uint64_t written = 0;

        for (const Wanted& module : wanted) {
            if (module.name.empty() || module.sizeOfImage == 0) continue;
            if (DumpModule(client, pid, module.base, output, module.name)) ++written;
        }

        guard.Release();

        Log("%llu of %zu module(s) written to %s", static_cast<unsigned long long>(written),
            wanted.size(), output.c_str());
        if (g_Log) Log("log written to %s", logPath.c_str());

        break;
    }

    if (g_Log) fclose(g_Log);
    return 0;
}
