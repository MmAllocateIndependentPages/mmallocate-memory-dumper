#pragma once

#include "Utils/Utils.h"
#include "Protocol.h"

class DumpComms {
public:
    struct Context {
        PEPROCESS TargetProcess;
        HANDLE TargetProcessId;
        KAPC_STATE ApcState;
        CommunicationPacket* CommBuffer;
        BOOLEAN Attached;
        BOOLEAN Connected;
    };

    static NTSTATUS FindAndConnect(Context& ctx);

    static void Disconnect(Context& ctx);
    static BOOLEAN IsAlive(Context& ctx);
    static CommunicationPacket* GetPacket(Context& ctx);

private:
    static NTSTATUS Attach(Context& ctx);
    static void Detach(Context& ctx);
    static NTSTATUS ConnectToProcess(Context& ctx, PEPROCESS process);
};
