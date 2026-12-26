#pragma once

#include "KernelSymbolProfile.h"
#include "Win32kDispatch.h"

namespace kncore
{
struct Win32kPolicyLayout
{
    uint32_t HighSessions;
    uint32_t LowSession;
    uint32_t SessionCount;
    uint32_t Helpers;
    uint32_t BitmapTable;
    uint32_t FilterTable;
    uint32_t Returns;
    uint32_t Wrappers;
    uint32_t Limit;
};

inline constexpr Win32kPolicyLayout PolicyLayout(bool current)
{
    return current ?
        Win32kPolicyLayout{0x87c60, 0x87c98, 0x87ca0, 0x71a60, 0x11938, 0xa1330, 0xa2a94, 0x2dd30, 0xa3074} :
        Win32kPolicyLayout{0x89ca0, 0x89cd8, 0x89ce0, 0x73a80, 0x11510, 0xa3330, 0xa4a94, 0x2fcc0, 0xa5074};
}

inline bool Win32kBasePolicyIdentity(const ModuleIdentity &identity, bool current = false)
{
    if (current)
    {
        return identity.Matched && identity.Machine == 0x8664 && identity.PdbAge == 1 && identity.Timestamp == 0x9fe74235 &&
            identity.ImageSize == 0x33c000 && identity.Base != 0 && ValidRange(identity.Base, identity.ImageSize) &&
            _wcsicmp(identity.PdbGuid.c_str(), L"{2DE45B83-EE8E-9434-2684-ED84BBBEC1B2}") == 0;
    }
    return identity.Matched && identity.Machine == 0x8664 && identity.PdbAge == 1 && identity.Timestamp == 0xd072766b &&
        identity.ImageSize == 0x33f000 && identity.Base != 0 && ValidRange(identity.Base, identity.ImageSize) &&
        _wcsicmp(identity.PdbGuid.c_str(), L"{49EC72D0-0D46-EF4D-3193-C271992D24AA}") == 0;
}

struct PolicyCodeBinding
{
    uint32_t Offset;
    bool Win32k;
    uint32_t Rva;
};

struct PolicyCodeProfile
{
    const wchar_t *Module;
    const wchar_t *Symbol;
    uint32_t Rva;
    uint32_t Size;
    const wchar_t *Hash;
    std::vector<PolicyCodeBinding> Calls;
};

inline const std::array<PolicyCodeProfile, 3> &Win32kPolicyCode(bool current = false)
{
    // Whole function hashes normalize only independently bound cross-image calls.
    static const std::array<PolicyCodeProfile, 3> profiles{{
        {L"win32kbase", L"IsWin32KSyscallFiltered", 0x105450, 0x6c,
         L"42c0194ffdb3417c7cca42345d2af50b47b4944a103d6281c884cd709f399851",
         {{0x14, false, 0x4890b0}, {0x2a, true, 0x5530}}},
        {L"win32kbase", L"NtUserWin32kSysCallFilterStub", 0x1760b0, 0x1c9,
         L"2485997f03e9b6c4a345be819d3ed314fed4561e2edf2d5c12c3616d2133a114",
         {{0x38, false, 0x4890b0}, {0x82, false, 0x45d7c0}, {0x91, false, 0x487360},
          {0xb4, false, 0x3cbc70}, {0xc0, false, 0x4c7c10}, {0xd4, true, 0x5530}}},
        {L"win32k", L"W32GetUserSessionState", 0x5530, 0x93,
         L"28a9194d72ec6d2090d6dc1eb8a10348252f384ff728222ea7e3ca18089ae640",
         {{0xe, false, 0x45d7c0}, {0x1d, false, 0x2cb700}, {0x69, false, 0x45d7c0}, {0x8e, false, 0x5438f0}}}}};
    static const std::array<PolicyCodeProfile, 3> profiles3501{{
        {L"win32kbase", L"IsWin32KSyscallFiltered", 0x101590, 0x6c,
         L"7febfadc8d4398bb5b9dce6d36801c2ea5cc8058ae22bf670dc44bfbcec710f8",
         {{0x14, false, 0x492460}, {0x2a, true, 0x5550}}},
        {L"win32kbase", L"NtUserWin32kSysCallFilterStub", 0x16b210, 0x1ca,
         L"3b507bff80ae911b964ffee2e27126befc32da8eb51977d9d2700ca5c5b1e96d",
         {{0x38, false, 0x492460}, {0x82, false, 0x45c000}, {0x91, false, 0x4905d0},
          {0xb4, false, 0x376bd0}, {0xc0, false, 0x4d2380}, {0xd4, true, 0x5550}}},
        {L"win32k", L"W32GetUserSessionState", 0x5550, 0x93,
         L"b2b52c57e993c0ce1f638828b47b99b410e67bb602f4ddfa7165500eefd2a524",
         {{0xe, false, 0x45c000}, {0x1d, false, 0x3add70}, {0x69, false, 0x45c000},
          {0x8e, false, 0x55d750}}}}};
    return current ? profiles3501 : profiles;
}

inline const std::array<CallbackCodeWindow, 4> &Win32kPolicyNtCode(bool current = false)
{
    static const std::array<CallbackCodeWindow, 4> windows{{
        {L"PsGetWin32KFilterSet", 0x4890b0, 0, L"65488b042588010000488b80b80000008b80e8060000c3"},
        {L"PsIsWin32KFilterEnabled", 0x4a1be0, 0, L"65488b042588010000488b88b80000008b8150070000c1e80e2401c3"},
        {L"PsIsWin32KFilterAuditEnabled", 0x4c7c10, 0, L"65488b042588010000488b88b80000008b8150070000c1e80f2401c3"},
        {L"PsGetProcessSessionIdEx", 0x2cb700, 0, L"488b81e80200004885c07507b8ffffffffc3cc8b89fc0500000fbae10c72ed8b4008c3"}}};
    static const std::array<CallbackCodeWindow, 4> windows3501{{
        {L"PsGetWin32KFilterSet", 0x492460, 0, L"65488b042588010000488b80b80000008b80e8060000c3"},
        {L"PsIsWin32KFilterEnabled", 0x4ae410, 0, L"65488b042588010000488b88b8000000f78150070000004000000f95c0c3"},
        {L"PsIsWin32KFilterAuditEnabled", 0x4d2380, 0, L"65488b042588010000488b88b8000000f78150070000008000000f95c0c3"},
        {L"PsGetProcessSessionIdEx", 0x3add70, 0, L"488b81e80200004885c07507b8ffffffffc3cc8b89fc0500000fbae10c72ed8b4008c3"}}};
    return current ? windows3501 : windows;
}

template <typename Hash>
bool VerifyPolicyFunction(std::vector<unsigned char> bytes, const PolicyCodeProfile &profile, uint64_t address,
                          uint64_t nt, uint64_t win32k, Hash hash)
{
    if (bytes.size() != profile.Size)
    {
        return false;
    }
    for (const auto &binding : profile.Calls)
    {
        const auto offset = binding.Offset;
        const auto target = (binding.Win32k ? win32k : nt) + binding.Rva;
        if (offset == 0 || offset > bytes.size() || bytes.size() - offset < 4 || bytes[offset - 1] != 0xe8 ||
            DispatchRelative(address + offset + 4, DispatchU32(bytes, offset)) != target)
        {
            return false;
        }
        std::fill_n(bytes.begin() + offset, 4, static_cast<unsigned char>(0));
    }
    return hash(bytes) == profile.Hash;
}

template <typename Resolve, typename Hash>
bool VerifyWin32kPolicyProfile(TargetReader &reader, const ModuleIdentity &nt, const ModuleIdentity &win32k,
                              const ModuleIdentity &base, Resolve resolve, Hash hash)
{
    const bool current = build3501::Nt(nt);
    const bool matched = current ? build3501::Win32k(win32k) :
        CallbackProfile28000Identity(nt) && Win32kServiceProfileIdentity(win32k);
    if (!matched || !Win32kBasePolicyIdentity(base, current))
    {
        return false;
    }
    for (const auto &window : Win32kPolicyNtCode(current))
    {
        if (resolve(L"nt", window.Symbol) != nt.Base + window.SymbolRva)
        {
            return false;
        }
        const auto length = std::wcslen(window.Bytes) / 2;
        const auto bytes = reader.Read(AddressSpace::Virtual, nt.Base + window.SymbolRva, length);
        if (!ExactBytes(bytes, length))
        {
            return false;
        }
        constexpr wchar_t hex[] = L"0123456789abcdef";
        for (size_t i = 0; i < length; ++i)
        {
            if (window.Bytes[i * 2] != hex[bytes.Bytes[i] >> 4] || window.Bytes[i * 2 + 1] != hex[bytes.Bytes[i] & 15])
            {
                return false;
            }
        }
    }
    for (const auto &profile : Win32kPolicyCode(current))
    {
        const auto address = (std::wstring_view(profile.Module) == L"win32k" ? win32k.Base : base.Base) + profile.Rva;
        if (resolve(profile.Module, profile.Symbol) != address)
        {
            return false;
        }
        const auto bytes = reader.Read(AddressSpace::Virtual, address, profile.Size);
        if (!ExactBytes(bytes, profile.Size) || !VerifyPolicyFunction(bytes.Bytes, profile, address, nt.Base, win32k.Base, hash))
        {
            return false;
        }
    }
    return true;
}
} // namespace kncore
