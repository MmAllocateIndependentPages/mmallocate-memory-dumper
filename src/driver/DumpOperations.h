#pragma once

#include "Utils/Utils.h"
#include "Protocol.h"

class DumpOperations {
public:
    static void Handle(CommunicationPacket* pkt);

private:
    static void HandleRead(CommunicationPacket* pkt);
    static void HandleDumpChunk(CommunicationPacket* pkt);
    static void HandleGetProcessId(CommunicationPacket* pkt);
    static void HandleQueryTarget(CommunicationPacket* pkt);
    static void HandleQueryModules(CommunicationPacket* pkt);
    static void HandleSuspend(CommunicationPacket* pkt);
    static void HandleResume(CommunicationPacket* pkt);

    static NTSTATUS CopyToUser(UINT64 userBuffer, const void* source, SIZE_T size);
};
