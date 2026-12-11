#pragma once
#include <ntifs.h>
#include <ntddk.h>
#include <ntstrsafe.h>

#define CACHE_SIZE                 256
#define CACHE_TTL_MS               5000

#ifdef NDEBUG
#define ENABLE_DEBUG_DBGVIEW       0
#else
#define ENABLE_DEBUG_DBGVIEW       1
#endif

#define LOG_LEVEL_VERBOSE          0
#define LOG_LEVEL_NORMAL           1
#define LOG_LEVEL_ERRORS_ONLY      2
#define LOG_LEVEL_SILENT           3

#define CURRENT_LOG_LEVEL          LOG_LEVEL_NORMAL

#ifndef POOL_FLAG_NON_PAGED
#define POOL_FLAG_NON_PAGED 0x0000000000000040UI64
#endif

#ifndef MM_COPY_MEMORY_PHYSICAL
#define MM_COPY_MEMORY_PHYSICAL 0x1
#endif

enum class LogLevel { Info, Success, Warning, Error };

inline void Log(LogLevel level, const char* component, const char* msg, NTSTATUS status = STATUS_SUCCESS) {
#if ENABLE_DEBUG_DBGVIEW && (CURRENT_LOG_LEVEL < LOG_LEVEL_SILENT)

#if CURRENT_LOG_LEVEL == LOG_LEVEL_ERRORS_ONLY
    if (level != LogLevel::Error) return;
#endif

    const char* prefix = "";
    switch (level) {
    case LogLevel::Info:    prefix = "[INFO]"; break;
    case LogLevel::Success: prefix = "[OK]"; break;
    case LogLevel::Warning: prefix = "[WARN]"; break;
    case LogLevel::Error:   prefix = "[ERROR]"; break;
    }

    if (status != STATUS_SUCCESS) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "%s [%s] %s - Status: 0x%08X\n", prefix, component, msg, status);
    }
    else {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "%s [%s] %s\n", prefix, component, msg);
    }
#else
    UNREFERENCED_PARAMETER(level);
    UNREFERENCED_PARAMETER(component);
    UNREFERENCED_PARAMETER(msg);
    UNREFERENCED_PARAMETER(status);
#endif
}

#define LogInfo(comp, msg)          Log(LogLevel::Info, comp, msg)
#define LogSuccess(comp, msg)       Log(LogLevel::Success, comp, msg)
#define LogWarning(comp, msg)       Log(LogLevel::Warning, comp, msg)
#define LogError(comp, msg, status) Log(LogLevel::Error, comp, msg, status)
