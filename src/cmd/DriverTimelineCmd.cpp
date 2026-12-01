#include "TimelineSources.h"
#include "../core/DriverEvent.h"
#include "../util/FileReader.h"
#include <winevt.h>
#include <array>
#include <vector>
#pragma comment(lib, "wevtapi.lib")

namespace kncmd
{
namespace
{
struct EventHandle
{
    EVT_HANDLE value{};
    ~EventHandle() { if (value) EvtClose(value); }
};

// All field paths are constants. No input from the event becomes a query.
constexpr LPCWSTR fields[] = {L"Event/System/Provider/@Name", L"Event/System/Channel", L"Event/System/EventID",
    L"Event/System/Computer", L"Event/System/EventRecordID", L"Event/EventData/Data[@Name='ServiceType']",
    L"Event/EventData/Data[@Name='ImagePath']", L"Event/EventData/Data[@Name='ImageLoaded']",
    L"Event/EventData/Data[@Name='FileNameBuffer']", L"Event/EventData/Data[@Name='Hashes']", L"Event/System/TimeCreated/@SystemTime"};

std::wstring Field(const EVT_VARIANT &v)
{
    if (v.Type == EvtVarTypeString && v.StringVal) return v.StringVal;
    if (v.Type == EvtVarTypeFileTime) return std::to_wstring(v.FileTimeVal);
    if (v.Type == EvtVarTypeUInt16) return std::to_wstring(v.UInt16Val);
    if (v.Type == EvtVarTypeUInt32) return std::to_wstring(v.UInt32Val);
    if (v.Type == EvtVarTypeUInt64) return std::to_wstring(v.UInt64Val);
    return {};
}

bool Render(EVT_HANDLE context, EVT_HANDLE event, DWORD flags, std::vector<ULONGLONG> &words, DWORD &bytes, DWORD &count)
{
    bytes = count = 0;
    if (EvtRender(context, event, flags, 0, nullptr, &bytes, &count) || GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
        !bytes || bytes > 256 * 1024) return false;
    words.resize((bytes + 7) / 8);
    return EvtRender(context, event, flags, static_cast<DWORD>(words.size() * 8), words.data(), &bytes, &count) != FALSE;
}
}

static void ReadTimelineEvents(Ctx &ctx)
{
    knutil::FileReader file(ctx.Args[1], true);
    if (!file.IsOpen() || !file.Size() || file.Size() > (1ULL << 32))
    {
        ctx.Out.Fail(kncore::Status::IOError, L"Select a readable EVTX up to 4 GiB"); return;
    }
    std::wstring path(32768, L'\0');
    DWORD length = GetFinalPathNameByHandleW(file.NativeHandle(), path.data(), static_cast<DWORD>(path.size()), FILE_NAME_NORMALIZED);
    if (!length || length >= path.size()) { ctx.Out.Fail(kncore::Status::IOError, L"Cannot resolve locked file path"); return; }
    path.resize(length);
    EventHandle query{EvtQuery(nullptr, path.c_str(), L"*[System[(EventID=7045 or EventID=6 or EventID=3076 or EventID=3077)]]", EvtQueryFilePath | EvtQueryForwardDirection)};
    if (!query.value) { ctx.Out.Fail(kncore::Status::IOError, L"EVTX query failed", {L"Win32", GetLastError(), L"EvtQuery", path}); return; }
    auto paths = std::to_array(fields);
    EventHandle context{EvtCreateRenderContext(static_cast<DWORD>(paths.size()), paths.data(), EvtRenderContextValues)};
    if (!context.value) { ctx.Out.Fail(kncore::Status::IOError, L"Cannot create EVTX field context"); return; }
    auto &result = ctx.Out.Details;
    result.Source = L"selected-file:EVTX";
    result.Collected.Complete = false;
    result.Collected.StopReason = L"ObservationLimit";
    size_t totalXml = 0;
    while (result.Collected.Visited < 4096 && totalXml < 4 * 1024 * 1024)
    {
        if (ctx.Session.Cancelled()) { result.State = kncore::Status::Cancelled; result.Collected.StopReason = L"Cancelled"; break; }
        EventHandle event; DWORD count = 0;
        if (!EvtNext(query.value, 1, &event.value, 1000, 0, &count))
        {
            DWORD error = GetLastError();
            result.Collected.Complete = error == ERROR_NO_MORE_ITEMS && !result.Collected.Unknown;
            result.Collected.StopReason = error == ERROR_NO_MORE_ITEMS ? L"EndOfSelectedLog" : L"ReadError:" + std::to_wstring(error);
            break;
        }
        ++result.Collected.Visited;
        std::vector<ULONGLONG> values, xml;
        DWORD bytes{}, n{};
        if (!Render(context.value, event.value, EvtRenderEventValues, values, bytes, n) || n != paths.size() || bytes < n * sizeof(EVT_VARIANT))
        { ++result.Collected.Unknown; continue; }
        const auto *v = reinterpret_cast<const EVT_VARIANT *>(values.data());
        auto provider = Field(v[0]), channel = Field(v[1]), id = Field(v[2]);
        auto image = Field(v[id == L"7045" ? 6 : id == L"6" ? 7 : 8]);
        auto kind = kncore::DriverEventKind(provider, channel, id, Field(v[5]), image);
        if (kind.empty()) continue;
        auto row = knjson::Value::MakeObject();
        row.Set(L"kind", knjson::Value(kind)); row.Set(L"recordedComputer", knjson::Value(Field(v[3])));
        row.Set(L"sourcePath", knjson::Value(path)); row.Set(L"channel", knjson::Value(channel)); row.Set(L"recordId", knjson::Value(Field(v[4])));
        row.Set(L"recordedTime", knjson::Value(Field(v[10]))); row.Set(L"timeEncoding", knjson::Value(v[10].Type == EvtVarTypeFileTime ? L"UTC FILETIME" : L"source text"));
        row.Set(L"reportedImage", knjson::Value(image)); row.Set(L"reportedHashes", knjson::Value(Field(v[9])));
        if (Render(nullptr, event.value, EvtRenderEventXml, xml, bytes, n) && bytes >= 2 && bytes % 2 == 0)
        {
            row.Set(L"originalXml", knjson::Value(std::wstring(reinterpret_cast<const wchar_t *>(xml.data()), bytes / 2 - 1)));
            totalXml += bytes;
        }
        else { ++result.Collected.Unknown; row.Set(L"originalXmlUnavailable", knjson::Value(true)); }
        result.Rows.Push(row); ++result.Collected.Decoded;
        if (result.Collected.Decoded <= 128) ctx.Out.AddLine(kind + L" #" + Field(v[4]) + L" " + image);
    }
    if (!result.Collected.Complete && result.State == kncore::Status::Success) result.State = kncore::Status::Partial;
    result.Limitations.Push(knjson::Value(L"Records are separate observations in file order. No cross-host ordering, file identity or compromise is inferred."));
}

void DriverTimelineCommand(Ctx &ctx)
{
    ReadTimelineEvents(ctx);
    // A failed EVTX read must not gain rows from the other sources: the command keeps
    // reporting that its primary input was unreadable.
    if (ctx.Out.Details.State == kncore::Status::Success || ctx.Out.Details.State == kncore::Status::Partial)
    {
        AppendTimelineSources(ctx);
    }
}
}
