#include <Windows.h>
#include <d3d11.h>
#include <tchar.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include <mutex>
#include <thread>
#include <atomic>
#include <chrono>

#pragma comment(lib, "d3d11.lib")

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

#include "DumpClient.h"
#include "PeRebuild.h"

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

static ID3D11Device*            g_pd3dDevice = nullptr;
static ID3D11DeviceContext*     g_pd3dDeviceContext = nullptr;
static IDXGISwapChain*          g_pSwapChain = nullptr;
static ID3D11RenderTargetView*  g_mainRenderTargetView = nullptr;
static UINT                     g_ResizeWidth = 0, g_ResizeHeight = 0;

static void CreateRenderTarget() {
    ID3D11Texture2D* pBackBuffer = nullptr;
    g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer));
    if (pBackBuffer) {
        g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr, &g_mainRenderTargetView);
        pBackBuffer->Release();
    }
}

static void CleanupRenderTarget() {
    if (g_mainRenderTargetView) { g_mainRenderTargetView->Release(); g_mainRenderTargetView = nullptr; }
}

static bool CreateDeviceD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd = {};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    D3D_FEATURE_LEVEL featureLevel;
    const D3D_FEATURE_LEVEL featureLevelArray[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0, };
    HRESULT res = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
        featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (res == DXGI_ERROR_UNSUPPORTED)
        res = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0,
            featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (res != S_OK) return false;

    CreateRenderTarget();
    return true;
}

static void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

static LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam)) return true;
    switch (msg) {
    case WM_SIZE:
        if (wParam == SIZE_MINIMIZED) return 0;
        g_ResizeWidth = (UINT)LOWORD(lParam);
        g_ResizeHeight = (UINT)HIWORD(lParam);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

static DumpClient g_Client;
static std::atomic<bool> g_DriverConnected{ false };
static std::atomic<bool> g_Dumping{ false };
static std::atomic<bool> g_DumpDone{ false };

static std::mutex g_LogMutex;
static std::vector<std::string> g_LogLines;

static char g_ProcessName[256] = "";
static char g_OutputFolder[MAX_PATH] = "";
static bool g_IncludeWindows = false;
static bool g_SuspendTarget = true;
static bool g_KeepRaw = false;

static void AddLog(const char* fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, args);
    va_end(args);

    std::lock_guard<std::mutex> lock(g_LogMutex);
    g_LogLines.push_back(buf);
}

static std::string Narrow(const WCHAR* wide, size_t capacity) {
    size_t length = 0;
    while (length < capacity && wide[length]) ++length;
    if (!length) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, wide, (int)length, nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out((size_t)size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, (int)length, out.data(), size, nullptr, nullptr);
    return out;
}

static bool StartsWithNoCase(const std::string& value, const std::string& prefix) {
    if (value.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i)
        if (tolower((unsigned char)value[i]) != tolower((unsigned char)prefix[i])) return false;
    return true;
}

static bool DumpModule(DumpClient& client, uint64_t pid, uint64_t base,
    const std::string& folder, const std::string& name) {
    std::vector<uint8_t> headers(0x1000, 0);
    if (!client.ReadMemory(pid, base, headers.data(), headers.size())) {
        AddLog("  %-28s headers could not be read", name.c_str());
        return false;
    }

    pe::Layout layout;
    if (!pe::Parse(headers, layout)) {
        AddLog("  %-28s not a PE32+ image", name.c_str());
        return false;
    }

    std::vector<std::vector<uint8_t>> bodies;
    std::vector<bool> keep;
    std::vector<std::string> reasons;
    std::vector<uint8_t> scratch(kDumpChunkBytes);
    std::vector<uint64_t> holes(kDumpHoleWords, 0);

    const std::string rawPath = folder + "\\" + name + ".raw";
    HANDLE raw = CreateFileA(rawPath.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    uint64_t unreadable = 0, readPages = 0, zeroedPages = 0;

    for (const pe::Section& section : layout.sections) {
        const uint64_t bytes = section.virtualSize ? section.virtualSize : section.rawSize;
        std::vector<uint8_t> body((size_t)bytes, 0);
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
            std::memcpy(body.data() + done, scratch.data(), (size_t)taken);

            for (uint64_t page = 0; page < asked / kDumpPageBytes; ++page) {
                ++readPages;
                if (holes[page / 64] & (1ULL << (page % 64))) ++unreadable;
            }
            done += taken;
        }

        if (aborted) {
            if (raw != INVALID_HANDLE_VALUE) CloseHandle(raw);
            AddLog("  %-28s driver stopped inside %s", name.c_str(), section.name);
            return false;
        }

        if (raw != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER at = {};
            at.QuadPart = section.va;
            if (SetFilePointerEx(raw, at, nullptr, FILE_BEGIN)) {
                DWORD wrote = 0;
                WriteFile(raw, body.data(), (DWORD)body.size(), &wrote, nullptr);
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
        AddLog("  %-28s could not rebuild", name.c_str());
        return false;
    }

    const std::string path = folder + "\\" + name;
    HANDLE file = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (raw != INVALID_HANDLE_VALUE) CloseHandle(raw);
        AddLog("  %-28s cannot write (error %lu)", name.c_str(), GetLastError());
        return false;
    }

    DWORD written = 0;
    WriteFile(file, rebuilt.data(), (DWORD)rebuilt.size(), &written, nullptr);
    CloseHandle(file);

    std::string kept, dropped;
    for (size_t i = 0; i < layout.sections.size(); ++i) {
        std::string& where = keep[i] ? kept : dropped;
        if (!where.empty()) where += ", ";
        where += layout.sections[i].name;
    }

    AddLog("  %-28s %7.2f MB  %5.1f%% unreadable  kept: %s%s",
        name.c_str(), rebuilt.size() / 1048576.0,
        readPages ? (100.0 * unreadable / readPages) : 0.0,
        kept.c_str(), dropped.empty() ? "" : ("  dropped: " + dropped).c_str());

    if (zeroedPages)
        AddLog("       %llu ciphertext page(s) zeroed", (unsigned long long)zeroedPages);

    if (raw != INVALID_HANDLE_VALUE) {
        CloseHandle(raw);
        bool keepRaw = g_KeepRaw || zeroedPages > 0 || !dropped.empty();
        if (!keepRaw) DeleteFileA(rawPath.c_str());
    }

    return true;
}

static void DumpThread() {
    g_Dumping = true;
    g_DumpDone = false;

    std::string process = g_ProcessName;
    std::string folder = g_OutputFolder;

    if (process.empty()) {
        AddLog("[!] No process name specified");
        g_Dumping = false;
        return;
    }

    std::wstring wide(process.begin(), process.end());
    uint64_t pid = g_Client.GetProcessIdByName(wide.c_str());

    if (!pid) {
        AddLog("[!] No process called %s - is it running?", process.c_str());
        g_Dumping = false;
        return;
    }

    DumpTargetInfo target{};
    if (!g_Client.QueryTarget(pid, target) || target.Base == 0) {
        AddLog("[!] PID %llu found but image base unreadable", (unsigned long long)pid);
        g_Dumping = false;
        return;
    }

    auto modules = g_Client.QueryModules(pid);

    char winDir[MAX_PATH] = {};
    GetWindowsDirectoryA(winDir, MAX_PATH);
    std::string windows = std::string(winDir) + "\\";

    struct Wanted { uint64_t base; uint32_t size; std::string name; std::string path; };
    std::vector<Wanted> wanted;
    wanted.push_back({ target.Base, (uint32_t)target.SizeOfImage, process, "main image" });

    size_t skipped = 0;
    for (const auto& m : modules) {
        std::string name = Narrow(m.Name, 64);
        std::string path = Narrow(m.Path, 260);
        if (!m.SizeOfImage || name.empty() || m.Base == target.Base) continue;
        if (!g_IncludeWindows && !path.empty() && StartsWithNoCase(path, windows)) { ++skipped; continue; }
        wanted.push_back({ m.Base, m.SizeOfImage, name, path });
    }

    AddLog("[+] %s: PID %llu, %zu modules, %zu selected",
        process.c_str(), (unsigned long long)pid, modules.size(), wanted.size());

    std::string output = folder + "\\" + process + "_dump";
    CreateDirectoryA(output.c_str(), nullptr);

    uint64_t suspended = 0;
    if (g_SuspendTarget) {
        if (!g_Client.Suspend(pid)) {
            AddLog("[!] Could not suspend PID %llu", (unsigned long long)pid);
            g_Dumping = false;
            return;
        }
        suspended = pid;
    }

    uint64_t written = 0;
    for (const auto& m : wanted) {
        if (m.name.empty() || m.size == 0) continue;
        if (DumpModule(g_Client, pid, m.base, output, m.name)) ++written;
    }

    if (suspended) g_Client.Resume(suspended);

    AddLog("[+] %llu of %zu module(s) written to %s",
        (unsigned long long)written, wanted.size(), output.c_str());

    g_Dumping = false;
    g_DumpDone = true;
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int) {
    (void)hInstance;

    char exePath[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, exePath, MAX_PATH);
    std::string exeDir(exePath);
    exeDir = exeDir.substr(0, exeDir.find_last_of('\\'));
    strncpy_s(g_OutputFolder, exeDir.c_str(), _TRUNCATE);

    WNDCLASSEXW wc = { sizeof(wc), CS_CLASSDC, WndProc, 0, 0,
        GetModuleHandle(nullptr), nullptr, nullptr, nullptr, nullptr, L"mmallocate_gui", nullptr };
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowW(wc.lpszClassName, L"mmallocate",
        WS_OVERLAPPEDWINDOW, 100, 100, 720, 520, nullptr, nullptr, wc.hInstance, nullptr);

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 4.0f;
    style.FrameRounding = 3.0f;
    style.GrabRounding = 3.0f;
    style.FramePadding = ImVec2(8, 4);
    style.ItemSpacing = ImVec2(8, 6);

    auto& colors = style.Colors;
    colors[ImGuiCol_WindowBg] = ImVec4(0.10f, 0.10f, 0.12f, 1.00f);
    colors[ImGuiCol_FrameBg] = ImVec4(0.16f, 0.16f, 0.18f, 1.00f);
    colors[ImGuiCol_FrameBgHovered] = ImVec4(0.22f, 0.22f, 0.25f, 1.00f);
    colors[ImGuiCol_FrameBgActive] = ImVec4(0.28f, 0.28f, 0.32f, 1.00f);
    colors[ImGuiCol_TitleBg] = ImVec4(0.08f, 0.08f, 0.09f, 1.00f);
    colors[ImGuiCol_TitleBgActive] = ImVec4(0.14f, 0.14f, 0.16f, 1.00f);
    colors[ImGuiCol_Button] = ImVec4(0.24f, 0.52f, 0.88f, 0.80f);
    colors[ImGuiCol_ButtonHovered] = ImVec4(0.30f, 0.58f, 0.94f, 1.00f);
    colors[ImGuiCol_ButtonActive] = ImVec4(0.18f, 0.44f, 0.78f, 1.00f);
    colors[ImGuiCol_Header] = ImVec4(0.22f, 0.22f, 0.26f, 1.00f);
    colors[ImGuiCol_HeaderHovered] = ImVec4(0.28f, 0.28f, 0.34f, 1.00f);
    colors[ImGuiCol_HeaderActive] = ImVec4(0.34f, 0.34f, 0.40f, 1.00f);
    colors[ImGuiCol_CheckMark] = ImVec4(0.40f, 0.70f, 1.00f, 1.00f);
    colors[ImGuiCol_TextDisabled] = ImVec4(0.50f, 0.50f, 0.55f, 1.00f);

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    AddLog("[*] Connecting to driver at 0x%llX...", (unsigned long long)COMM_BUFFER_ADDRESS);

    std::thread connectThread([] {
        auto* test = reinterpret_cast<CommunicationPacket*>(
            VirtualAlloc(reinterpret_cast<LPVOID>(COMM_BUFFER_ADDRESS),
                sizeof(CommunicationPacket), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!test) {
            AddLog("[-] VirtualAlloc at 0x%llX FAILED err=%lu",
                (unsigned long long)COMM_BUFFER_ADDRESS, GetLastError());
            return;
        }
        AddLog("[+] VirtualAlloc OK at %p, pid=%lu, size=%llu",
            test, GetCurrentProcessId(),
            (unsigned long long)sizeof(CommunicationPacket));

        BOOL locked = VirtualLock(test, sizeof(CommunicationPacket));
        AddLog("[*] VirtualLock: %s (err=%lu)", locked ? "OK" : "FAILED", GetLastError());

        VirtualUnlock(test, sizeof(CommunicationPacket));
        VirtualFree(test, 0, MEM_RELEASE);

        if (g_Client.Initialize(150)) {
            g_DriverConnected = true;
            AddLog("[+] Driver connected!");
        } else {
            AddLog("[-] Driver not responding. Map mmallocate.sys first with kdmapper.");
        }
    });
    connectThread.detach();

    const ImVec4 clearColor(0.06f, 0.06f, 0.07f, 1.00f);
    bool done = false;

    while (!done) {
        MSG msg;
        while (PeekMessage(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessage(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;

        if (g_ResizeWidth != 0 && g_ResizeHeight != 0) {
            CleanupRenderTarget();
            g_pSwapChain->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            g_ResizeWidth = g_ResizeHeight = 0;
            CreateRenderTarget();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(io.DisplaySize);
        ImGui::Begin("##main", nullptr,
            ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
            ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
            ImGuiWindowFlags_NoBringToFrontOnFocus);

        if (g_DriverConnected)
            ImGui::TextColored(ImVec4(0.4f, 1.0f, 0.4f, 1.0f), "Driver: Connected");
        else
            ImGui::TextColored(ImVec4(1.0f, 0.4f, 0.4f, 1.0f), "Driver: Not connected");

        ImGui::Separator();
        ImGui::Spacing();

        ImGui::Text("Process:");
        ImGui::SameLine();
        ImGui::SetNextItemWidth(200);
        ImGui::InputText("##process", g_ProcessName, sizeof(g_ProcessName));

        ImGui::Text("Output: ");
        ImGui::SameLine();
        ImGui::SetNextItemWidth(400);
        ImGui::InputText("##output", g_OutputFolder, sizeof(g_OutputFolder));

        ImGui::Checkbox("Include Windows DLLs", &g_IncludeWindows);
        ImGui::SameLine(250);
        ImGui::Checkbox("Suspend target", &g_SuspendTarget);
        ImGui::SameLine(420);
        ImGui::Checkbox("Keep .raw", &g_KeepRaw);

        ImGui::Spacing();

        bool canDump = g_DriverConnected && !g_Dumping && g_ProcessName[0] != '\0';
        if (!canDump) ImGui::BeginDisabled();
        if (ImGui::Button("Dump", ImVec2(120, 30))) {
            std::thread(DumpThread).detach();
        }
        if (!canDump) ImGui::EndDisabled();

        if (g_Dumping) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(1.0f, 0.8f, 0.2f, 1.0f), "Dumping...");
        } else if (g_DumpDone) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(0.4f, 1.0f, 0.4f, 1.0f), "Done!");
        }

        if (!g_DriverConnected && !g_Dumping) {
            ImGui::SameLine();
            if (ImGui::Button("Retry Connect", ImVec2(140, 30))) {
                AddLog("[*] Retrying connection (pid=%lu)...", GetCurrentProcessId());
                std::thread([] {
                    if (g_Client.Initialize(100)) {
                        g_DriverConnected = true;
                        AddLog("[+] Driver connected!");
                    } else {
                        AddLog("[-] Still not responding.");
                    }
                }).detach();
            }
        }

        ImGui::Separator();
        ImGui::Spacing();

        ImGui::Text("Log:");
        ImGui::BeginChild("##log", ImVec2(0, 0), ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
        {
            std::lock_guard<std::mutex> lock(g_LogMutex);
            for (const auto& line : g_LogLines) {
                if (line.size() > 2 && line[0] == '[') {
                    ImVec4 col(0.8f, 0.8f, 0.8f, 1.0f);
                    if (line[1] == '+') col = ImVec4(0.4f, 1.0f, 0.4f, 1.0f);
                    else if (line[1] == '-' || line[1] == '!') col = ImVec4(1.0f, 0.4f, 0.4f, 1.0f);
                    else if (line[1] == '*') col = ImVec4(0.6f, 0.7f, 1.0f, 1.0f);
                    ImGui::TextColored(col, "%s", line.c_str());
                } else {
                    ImGui::TextUnformatted(line.c_str());
                }
            }
            if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 10)
                ImGui::SetScrollHereY(1.0f);
        }
        ImGui::EndChild();

        ImGui::End();

        ImGui::Render();
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
        const float clear[4] = { clearColor.x, clearColor.y, clearColor.z, clearColor.w };
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        g_pSwapChain->Present(1, 0);
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupDeviceD3D();
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);

    return 0;
}
