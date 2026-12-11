#pragma once

#include <Windows.h>
#include <cstdint>
#include <mutex>
#include <vector>

#include "Protocol.h"
#include "DumpProtocol.h"

class DumpClient {
public:
    DumpClient() = default;
    ~DumpClient() { Cleanup(); }

    DumpClient(const DumpClient&) = delete;
    DumpClient& operator=(const DumpClient&) = delete;

    bool Initialize(int attempts = 100) {
        m_Packet = reinterpret_cast<CommunicationPacket*>(
            VirtualAlloc(reinterpret_cast<LPVOID>(COMM_BUFFER_ADDRESS),
                sizeof(CommunicationPacket), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));

        if (!m_Packet) return false;

        VirtualLock(m_Packet, sizeof(CommunicationPacket));

        ZeroMemory(m_Packet, sizeof(CommunicationPacket));
        m_Packet->Status = kHandshakeMagic;
        m_Packet->Lock = 0;

        for (int attempt = 0; attempt < attempts; ++attempt) {
            Sleep(100);
            if (m_Packet->Status != kHandshakeMagic) return true;
        }

        VirtualFree(m_Packet, 0, MEM_RELEASE);
        m_Packet = nullptr;
        return false;
    }

    void Cleanup() {
        std::lock_guard<std::mutex> guard(m_Lock);
        if (m_Packet) {
            VirtualFree(m_Packet, 0, MEM_RELEASE);
            m_Packet = nullptr;
        }
    }

    bool Connected() const { return m_Packet != nullptr; }

    uint64_t GetProcessIdByName(const wchar_t* name) {
        std::lock_guard<std::mutex> guard(m_Lock);
        if (!Reset()) return 0;

        m_Packet->Operation = OperationType::GetProcessId;
        wcsncpy_s(m_Packet->ProcessName, name, _TRUNCATE);

        if (!Submit() || GetPacketStatus(m_Packet) != PacketStatus::Ok) return 0;
        return m_Packet->ProcessIdResult;
    }

    bool QueryTarget(uint64_t pid, DumpTargetInfo& info) {
        std::lock_guard<std::mutex> guard(m_Lock);
        if (!Reset()) return false;

        m_Packet->Operation = static_cast<OperationType>(DumpQueryTarget);
        m_Packet->TargetPid = pid;

        if (!Submit() || GetPacketStatus(m_Packet) != PacketStatus::Ok) return false;

        info = *reinterpret_cast<const DumpTargetInfo*>(m_Packet->BatchOps);
        return true;
    }

    std::vector<DumpModuleInfo> QueryModules(uint64_t pid) {
        std::vector<DumpModuleInfo> modules;

        for (uint64_t start = 0; start < 2048; start += kDumpMaxModules) {
            std::lock_guard<std::mutex> guard(m_Lock);
            if (!Reset()) break;

            m_Packet->Operation = static_cast<OperationType>(DumpQueryModules);
            m_Packet->TargetPid = pid;
            m_Packet->Value = start;

            if (!Submit() || GetPacketStatus(m_Packet) != PacketStatus::Ok) break;

            const uint32_t count = (m_Packet->BatchCount < kDumpMaxModules) ? m_Packet->BatchCount : kDumpMaxModules;
            if (count == 0) break;

            const DumpModuleInfo* page = reinterpret_cast<const DumpModuleInfo*>(m_Packet->BatchOps);
            for (uint32_t index = 0; index < count; ++index) modules.push_back(page[index]);

            if (count < kDumpMaxModules) break;
        }

        return modules;
    }

    bool Suspend(uint64_t pid) { return Simple(static_cast<OperationType>(DumpSuspendProcess), pid); }
    bool Resume(uint64_t pid) { return Simple(static_cast<OperationType>(DumpResumeProcess), pid); }

    bool ReadMemory(uint64_t pid, uint64_t address, void* buffer, size_t size) {
        std::lock_guard<std::mutex> guard(m_Lock);
        if (!Reset() || !buffer || size == 0 || size > 0x4000) return false;

        m_Packet->Operation = OperationType::Read;
        m_Packet->TargetPid = pid;
        m_Packet->TargetAddress = address;
        m_Packet->Size = size;
        m_Packet->UsermodeBuffer = reinterpret_cast<uint64_t>(buffer);

        return Submit() && GetPacketStatus(m_Packet) == PacketStatus::Ok;
    }

    bool DumpChunk(uint64_t pid, uint64_t address, void* buffer, uint64_t size, uint64_t* holes) {
        std::lock_guard<std::mutex> guard(m_Lock);
        if (!Reset() || !buffer || !holes) return false;
        if (size == 0 || size > kDumpChunkBytes || (size % kDumpPageBytes) != 0) return false;

        m_Packet->Operation = OperationType::DumpChunk;
        m_Packet->TargetPid = pid;
        m_Packet->TargetAddress = address;
        m_Packet->Size = size;
        m_Packet->UsermodeBuffer = reinterpret_cast<uint64_t>(buffer);

        if (!Submit() || GetPacketStatus(m_Packet) != PacketStatus::Ok) return false;

        memcpy(holes, m_Packet->DumpHoles, sizeof(m_Packet->DumpHoles));
        return true;
    }

private:

    static constexpr ULONG64 kHandshakeMagic = kDumpHandshakeMagic;

    bool Simple(OperationType operation, uint64_t pid) {
        std::lock_guard<std::mutex> guard(m_Lock);
        if (!Reset()) return false;

        m_Packet->Operation = operation;
        m_Packet->TargetPid = pid;

        return Submit() && GetPacketStatus(m_Packet) == PacketStatus::Ok;
    }

    bool Reset() {
        if (!m_Packet) return false;
        ZeroMemory(m_Packet, sizeof(CommunicationPacket));
        m_Packet->Lock = 0;
        m_Packet->Status = 0;
        return true;
    }

    bool Submit() {
        _WriteBarrier();
        m_Packet->Lock = 1;

        const ULONGLONG deadline = GetTickCount64() + 5000;
        while (m_Packet->Lock == 1) {
            if (GetTickCount64() >= deadline) return false;
            _mm_pause();
        }

        return true;
    }

    CommunicationPacket* m_Packet = nullptr;
    std::mutex m_Lock;
};
