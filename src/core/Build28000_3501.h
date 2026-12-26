#pragma once

#include "CollectorRead.h"
#include <array>
#include <cwchar>

namespace kncore
{
struct CallbackCodeWindow
{
    const wchar_t *Symbol;
    uint32_t SymbolRva;
    uint32_t Offset;
    const wchar_t *Bytes;
};

// Exact public-symbol and image checks for the 28000.3501 x64 servicing build.
// Never select a profile by the OS build number alone.
namespace build3501
{
inline constexpr wchar_t Kernel[] = L"NT-28000.3501-symbols-PDB-C66CB99A-age1";
inline constexpr wchar_t Callbacks[] = L"NT-28000.3501-callbacks-PDB-C66CB99A-age1";
inline constexpr wchar_t Piddb[] = L"NT-28000.3501-PiDDB-PDB-C66CB99A-age1";
inline constexpr wchar_t Ci[] = L"CI-28000.3501-hash-cache-PDB-813E8860-age1";
inline constexpr wchar_t Gui[] = L"WIN32K-28000.3501-services-PDB-09712CA1-age1";
inline constexpr wchar_t Wfp[] = L"WFP-28000.3501-NETIO-A1885A60-FWPKCLNT-00828035";

inline bool Nt(const ModuleIdentity &identity)
{
    return identity.Matched && identity.Machine == 0x8664 && identity.PdbAge == 1 &&
           identity.Timestamp == 0x27ac74e7 && identity.ImageSize == 0x1459000 &&
           _wcsicmp(identity.PdbGuid.c_str(), L"{C66CB99A-9B4D-22E7-ADF0-F4EE888CBB4D}") == 0 &&
           identity.Base != 0 && ValidRange(identity.Base, identity.ImageSize);
}

inline bool CodeIntegrity(const ModuleIdentity &identity)
{
    return identity.Matched && identity.Machine == 0x8664 && identity.PdbAge == 1 &&
           identity.Timestamp == 0x520d692b && identity.ImageSize == 0x11a000 &&
           _wcsicmp(identity.PdbGuid.c_str(), L"{813E8860-8695-FB5B-4354-CA4E4B7F9FE5}") == 0 &&
           identity.Base != 0 && ValidRange(identity.Base, identity.ImageSize);
}

inline bool Netio(const ModuleIdentity &identity)
{
    return identity.Matched && identity.Machine == 0x8664 && identity.PdbAge == 1 &&
           identity.Timestamp == 0xef5e31f5 && identity.ImageSize == 0xb9000 &&
           _wcsicmp(identity.PdbGuid.c_str(), L"{A1885A60-3DDF-AFDA-A5D6-3FF5BB97FBC2}") == 0 &&
           identity.Base != 0 && ValidRange(identity.Base, identity.ImageSize);
}

inline bool Fwpkclnt(const ModuleIdentity &identity)
{
    return identity.Matched && identity.Machine == 0x8664 && identity.PdbAge == 1 &&
           identity.Timestamp == 0xa53bd030 && identity.ImageSize == 0x8a000 &&
           _wcsicmp(identity.PdbGuid.c_str(), L"{00828035-FC12-EF37-59D5-9CD761C9013D}") == 0 &&
           identity.Base != 0 && ValidRange(identity.Base, identity.ImageSize);
}

inline bool Win32k(const ModuleIdentity &identity)
{
    return identity.Matched && identity.Machine == 0x8664 && identity.PdbAge == 1 &&
           identity.Timestamp == 0xb6a193aa && identity.ImageSize == 0xc8000 &&
           _wcsicmp(identity.PdbGuid.c_str(), L"{09712CA1-AD23-2CB6-D56C-8AB90BFFAB63}") == 0 &&
           identity.Base != 0 && ValidRange(identity.Base, identity.ImageSize);
}

inline constexpr CallbackCodeWindow process[] = {
    {L"ExAllocateCallBack", 0xb38918, 0x10, L"ba18000000"},
    {L"ExAllocateCallBack", 0xb38918, 0x28, L"488978084889581048c70000000000"},
    {L"PspSetCreateProcessNotifyRoutine", 0xb32c54, 0x34, L"33ed4c8d2d8f803d0083fd4073394c8d24ed000000004d03e5498bcc"},
};

inline constexpr CallbackCodeWindow thread[] = {
    {L"ExAllocateCallBack", 0xb38918, 0x10, L"ba18000000"},
    {L"ExAllocateCallBack", 0xb38918, 0x28, L"488978084889581048c70000000000"},
    {L"PspSetCreateThreadNotifyRoutine", 0x8146f8, 0x22, L"83fb40735e488d0dfa676f004533c0488d0cd9488bd7"},
};

inline constexpr CallbackCodeWindow image[] = {
    {L"ExAllocateCallBack", 0xb38918, 0x10, L"ba18000000"},
    {L"ExAllocateCallBack", 0xb38918, 0x28, L"488978084889581048c70000000000"},
    {L"PsSetLoadImageNotifyRoutineEx", 0xb387f0, 0x28, L"33db83fb407360488d0dfa223d004533c0488d0cd9488bd7"},
};

inline constexpr CallbackCodeWindow object[] = {
    {L"ObRegisterCallbacks", 0x98a7e0, 0x14d, L"49c1e706488d53204903d74a89543b284a89543b204e896c3b588b442f084289443b304a895c3b38488b042f488b084a894c3b40488b442f104a89443b48488b442f184a89443b50"},
    {L"ObRegisterCallbacks", 0x98a7e0, 0x1fc, L"8bc14103cf48c1e00644097c0334"},
};

inline constexpr CallbackCodeWindow registry[] = {
    {L"CmpRegisterCallbackInternal", 0x9fb52c, 0x30, L"ba5000000041b8434d6362b900010000"},
    {L"CmpRegisterCallbackInternal", 0x9fb52c, 0x5e, L"4889400841b8434d63614889004883c040488943484889008b431433d083e201c743100000000033d048896b208953144c8973280fb7076689433266894330"},
    {L"CmpInsertCallbackInListByAltitude", 0x9fb650, 0x16, L"488b058b0f50004c8d359c0f500048ffc04889057a0f500048894718488b1d870f5000"},
    {L"CmpInsertCallbackInListByAltitude", 0x9fb650, 0x67, L"48890f33db4889470848897908488938f0ff057e484f00"},
    {L"CmpEnumerateCallback", 0x9fb710, 0x48, L"483bca74178b411085c07905488b09ebeff0ff4110488b792848890e"},
};

inline constexpr CallbackCodeWindow dispatch[] = {
    {L"W32GetSessionStateForSession", 0x5e50, 0x0, L"83f901720f488b05041e0800ffc9488b04c8c3cc8bc1488d0d2b1e0800488b04c1c3"},
    {L"W32GetSessionState", 0x3330, 0x2a, L"83f80172158d48ff488b05f7480800488b04c8"},
    {L"W32GetSessionState", 0x3330, 0x44, L"8bc8488d051b490800488b04c8"},
    {L"W32GetMaxSessionCount", 0x153b0, 0x27, L"8b1dc3280700"},
    {L"W32GetMaxSessionCount", 0x153b0, 0x4e, L"8d43014883c4205bc3"},
    {L"W32SessionInitialize", 0x57b8, 0x4d8, L"488b05c91f080048833cf000"},
    {L"SysEntryGetW32pServiceTableFilter", 0x1adb0, 0x0, L"488d0579650800c3"},
    {L"SysEntryGetW32pServiceLimitFilter", 0x17320, 0x0, L"8b054ebd0800c3"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> dispatchSymbols[] = {
    {L"gSessionGlobalSlots", 0x87c60},
    {L"gLowSessionGlobalSlots", 0x87c98},
    {L"gAvailableSlots", 0x87ca0},
    {L"W32pServiceTableFilter", 0xa1330},
    {L"W32pServiceLimitFilter", 0xa3074},
    {L"W32pArgumentTableFilter", 0xa3078},
};

inline constexpr CallbackCodeWindow services[] = {
    {L"SysEntryGetW32pServiceTable", 0x1ada0, 0x0, L"488d0559420800c3"},
    {L"SysEntryGetW32pServiceLimit", 0x1ad90, 0x0, L"8b05ae5f0800c3"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> servicesSymbols[] = {
    {L"W32pServiceTable", 0x9f000},
    {L"W32pServiceLimit", 0xa0d44},
    {L"W32pArgumentTable", 0xa0d48},
};

inline constexpr CallbackCodeWindow ciHash[] = {
    {L"I_PEUpdateHashCache", 0x982ec, 0xfe, L"498b1e4885db742f488d4b1841b814000000498bd5"},
    {L"I_PEUpdateHashCache", 0x982ec, 0x11f, L"4883f8140f84d6000000488b1bebd34c8d356f4c0500"},
    {L"I_PEUpdateHashCache", 0x982ec, 0x142, L"410fb717b9020100004883c25241b850454155"},
    {L"I_PEUpdateHashCache", 0x982ec, 0x169, L"410f104500498bd70f114618418b4d10894e28488d4e08410f1004240f11462c418b44241089463c410fb7076683c0026689460a410fb707668901488d464848894610"},
    {L"I_PEUpdateHashCache", 0x982ec, 0x1b8, L"897e40c7464400000000498b06488906498936ff4500"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> ciHashSymbols[] = {
    {L"g_KernelHashBucketList", 0xed090},
};

inline constexpr CallbackCodeWindow filtered[] = {
    {L"KeAddSystemServiceTable", 0xb77d90, 0x2e, L"488d05fba644008d4aff48c1e1054c89140144894401104c894c0118"},
    {L"KiSystemServiceRepeat", 0x753be8, 0xe, L"f74378800000007413f743780000200074074c8d1db1e886004d8bd3"},
    {L"KiSystemServiceRepeat", 0x753be8, 0x35, L"4d8b143a4d631c82498bc349c1fb044d03d3"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> filteredSymbols[] = {
    {L"KeServiceDescriptorTableFilter", 0xfc24c0},
};

inline constexpr CallbackCodeWindow alpc[] = {
    {L"AlpcpInitializePort", 0x9278e0, 0x2c, L"488bd9"},
    {L"AlpcpInitializePort", 0x9278e0, 0xc0, L"8b81a0010000"},
    {L"AlpcpInitializePort", 0x9278e0, 0xd1, L"8d0c1233c883e10633c8"},
    {L"AlpcpInitializePort", 0x9278e0, 0x141, L"488b05d0d95e00488d0dc1d95e00483908"},
    {L"AlpcpInitializePort", 0x9278e0, 0x175, L"4889430848890b4889184883c8ff48891d8ed95e00"},
    {L"AlpcpDestroyPort", 0x927fa4, 0x13, L"488bd9"},
    {L"AlpcpDestroyPort", 0x927fa4, 0x4a, L"488b03483958087558488b530848391a754f48890248895008"},
    {L"AlpcpCreateClientPort", 0x925db0, 0x489, L"ba02000000488bcbe89a160000"},
    {L"AlpcpAcceptConnectPort", 0x966b0c, 0x3fa, L"4533c0418d5003498bcfe8cb09fcff"},
    {L"AlpcpCreateConnectionPort", 0x98b0e0, 0xc6, L"be01000000"},
    {L"AlpcpCreateConnectionPort", 0x98b0e0, 0xf2, L"8bd6488b5c2458488bcbe8ffc6f9ff"},
    {L"AlpcpCreatePort", 0x9669b4, 0x1e, L"488b1547b36500"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> alpcSymbols[] = {
    {L"AlpcpPortList", 0xf153f0},
    {L"AlpcPortObjectType", 0xfc1d20},
};

inline constexpr CallbackCodeWindow types[] = {
    {L"ObGetObjectType", 0xa526f0, 0x0, L"488d51d048c1ea083251e8488d0dfe01570032154cf856000fb6c2488b04c1c3"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> typesSymbols[] = {
    {L"ObTypeIndexTable", 0xfc2900},
    {L"ObHeaderCookie", 0xfc1f54},
};

inline constexpr CallbackCodeWindow names[] = {
    {L"ObQueryNameInfo", 0xa53100, 0x0, L"0fb651eaf6c202750433c0c3"},
    {L"ObQueryNameInfo", 0xa53100, 0xd, L"488d41d083e203488d0d45214c000fb60c0a482bc1c3"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> namesSymbols[] = {
    {L"ObpInfoMaskToOffset", 0xf15260},
};

inline constexpr CallbackCodeWindow shadow[] = {
    {L"KeAddSystemServiceTable", 0xb77d90, 0xd0, L"4c891539a5440044890542a544004c890d43a54400"},
    {L"KeAddSystemServiceTable", 0xb77d90, 0xf6, L"4c8b1513a54400488d050ca54400448b0de1d23700448b1d0ea54400"},
    {L"KeAddSystemServiceTable", 0xb77d90, 0x118, L"4585db74268bc3448d4301418bd849631482488bc248c1f804418b0c02"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> shadowSymbols[] = {
    {L"KeServiceDescriptorTableShadow", 0xfc2380},
};

inline constexpr CallbackCodeWindow silo[] = {
    {L"PsGetServerSiloGlobals", 0x2a0ab0, 0x0, L"4885c97509488d05849ed200"},
    {L"PsGetServerSiloGlobals", 0x2a0ab0, 0xe, L"488b81e0050000c3"},
    {L"EtwpFreeLoggerContext", 0x9f1f64, 0x286, L"488b85c802000033d2488bcb4ac704f801000000"},
    {L"EtwpGetLoggerTimeStamp", 0x2aa9f0, 0x10, L"488b41184885c00f85b8000000"},
    {L"EtwpGetLoggerTimeStamp", 0x2aa9f0, 0xd5, L"4883e801742f4883e8010f84de0200004883f8010f85cd020000"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> siloSymbols[] = {
    {L"PspHostSiloGlobals", 0xfca940},
};

inline constexpr CallbackCodeWindow nmi[] = {
    {L"KeRegisterNmiCallback", 0x6086b0, 0xf, L"488bfa488bf1ba2000000041b84b4e4d498d4a20e8784d6100488bd8"},
    {L"KeRegisterNmiCallback", 0x6086b0, 0x37, L"488970084889781048895818e868aec4ff488b15513b9400488d0d423b94004889138ad048891d3e3b9400"},
    {L"KiProcessNMI", 0x60e920, 0x81, L"488b1da8d893004032ff4885db7420488b4308408ad7488b4b10"},
    {L"KiProcessNMI", 0x60e920, 0xa0, L"488b1b400af84885db75e5"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> nmiSymbols[] = {
    {L"KiNmiCallbackListHead", 0xf4c250},
};

inline constexpr CallbackCodeWindow unloaded[] = {
    {L"MiRememberUnloadedDriver", 0xa78904, 0x1f, L"488b0d9e1648004885c90f84990000008b058716480083f8320f83ba000000488d1480488d3cd1"},
    {L"MiRememberUnloadedDriver", 0xa78904, 0x6f, L"48894708"},
    {L"MiRememberUnloadedDriver", 0xa78904, 0x99, L"0fb706488d4c24606689074c03f50fb746026689470248896f104c897718e8d0df81ff48894720ff05f6154800"},
    {L"MiRememberUnloadedDriver", 0xa78904, 0xd1, L"bad0070000448bc8b94000000041b84d6d4454e823948fff488905d4154800"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> unloadedSymbols[] = {
    {L"MmUnloadedDrivers", 0xef9fc8},
    {L"MmLastUnloadedDriver", 0xef9fc0},
};

inline constexpr CallbackCodeWindow piddb[] = {
    {L"RtlInsertElementGenericTableFullAvl", 0x42d0c0, 0xb3, L"4c8bc6488d4f20498bd7e87e863200"},
    {L"PiCompareDDBCacheEntries", 0x986820, 0xf, L"450fb74810488bfa0fb75210498bd84d8b4018488bf149d1e9488b4f1848d1eac644242001e807030000"},
    {L"PiCompareDDBCacheEntries", 0x986820, 0x46, L"8b43208b4f203bc1"},
    {L"PiUpdateDriverDBCache", 0xb1ea64, 0x10b, L"4533c9488d55c0488d0d13a94b00458d4138e88adf90ff"},
    {L"PiUpdateDriverDBCache", 0xb1ea64, 0x1d0, L"44897de4f30f7f45e8418b46088945e0"},
    {L"PiLookupInDDBCache", 0x91d048, 0x12a, L"8b58244885ed7490"},
};

inline constexpr std::pair<const wchar_t *, uint32_t> piddbSymbols[] = {
    {L"PiDDBCacheTable", 0xfd9490},
};

inline constexpr CallbackCodeWindow netio[] = {
    {L"FeGetWfpGlobalPtr", 0x62570, 0x0, L"488b0541450300c3"},
    {L"FeEnumLayer", 0x10080, 0x4d, L"663bba80010000"},
    {L"FeGetRefCalloutEx", 0x1afc0, 0x9b, L"488b1556ba07003bba980100007328488b82a0010000488d0c7f48c1e1054803c14889068b500440f6c501747a0fb6480c0bca85c9750a"},
    {L"FeRegisterCalloutEntry", 0x1d4cc, 0x95, L"44893b8d6801896b044183ff030f85ef0000004c897328"},
    {L"FeRegisterCalloutEntry", 0x1d4cc, 0xb4, L"4c8bb424a8000000488943188b8424900000008943308a84249800000088434e4c896b204d85f60f85f9000000837b50000fb78424b00000006689434c"},
    {L"FeRegisterCalloutEntry", 0x1d4cc, 0x197, L"4c897310"},
    {L"FeRegisterCalloutEntry", 0x1d4cc, 0x1e9, L"4c897340"},
    {L"FeAddCalloutEntry", 0x1d400, 0x60, L"c644110c01"},
    {L"AddFilterToFilterHashtable", 0xecb0, 0x89, L"896f1c488bd7488977204c897728488b056a7d08008b8890010000894f18488b0d5a7d08004c8b4710488b8988010000"},
    {L"KfdFindFilterById", 0x1b2b0, 0x42, L"488b4c2450488b4118488907"},
    {L"AddFilterToIndex", 0x4ae3c, 0x67, L"6644897f30"},
};

inline constexpr CallbackCodeWindow fwpkclnt[] = {
    {L"FwppCalloutFindById", 0x662d8, 0x0, L"3b0dba25feff73138bc1488d0c80488b05b325feff488d04c8c3"},
    {L"FwppCalloutAlloc", 0x66300, 0x3b, L"0f10450041834920014189"},
    {L"FwppCalloutRegister", 0x66068, 0xe7, L"894314834b2004"},
};

inline constexpr CallbackCodeWindow kernelHash[] = {
    {L"RtlLookupEntryHashTable", 0x43abc0, 0x50, L"41817b08800000004d8b432077528bca48c1e1044903c8"},
    {L"RtlLookupEntryHashTable", 0x43abc0, 0xb0, L"8d8280000000c7442430000000000fbdc8ba01000000d3e233d08d41f94d8b04c0eb8b"},
};

} // namespace build3501
} // namespace kncore
