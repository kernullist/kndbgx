#pragma once

#include "Architecture.h"
#include "Result.h"

namespace kncore
{
// DbgEng exposes an image range, not the ring index or the time of the unload.
inline knjson::Value DebuggerUnloadObservation(const TargetArchitecture &architecture, const std::wstring &name,
                                              uint64_t base, uint64_t size)
{
    if (name.empty() || size == 0 || base > UINT64_MAX - size ||
        !architecture.KernelPointer(base) || !architecture.KernelPointer(base + size - 1))
    {
        return {};
    }
    auto row = knjson::Value::MakeObject();
    row.Set(L"kind", knjson::Value(L"DebuggerUnloadedModule"));
    row.Set(L"source", knjson::Value(L"DbgEngUnloadedModules"));
    row.Set(L"historical", knjson::Value(true));
    row.Set(L"name", knjson::Value(name));
    row.Set(L"StartAddress", knjson::Value(Hex(base)));
    row.Set(L"EndAddress", knjson::Value(Hex(base + size)));
    row.Set(L"CurrentTime", knjson::Value());
    row.Set(L"identityComplete", knjson::Value(false));
    return row;
}

inline bool HistoryCollectionTerminated(Status state)
{
    return state == Status::Cancelled || state == Status::StaleContext || state == Status::InternalFault;
}

// Keep collection metadata separate so every visible row is an actual record.
inline bool AppendHistoryCollection(Result &combined, const Result &child, size_t maxRows = 65536)
{
    if (!combined.Analysis.IsObject())
    {
        combined.Analysis = knjson::Value::MakeObject();
    }
    auto collections = combined.Analysis.Get(L"collections");
    if (!collections.IsArray())
    {
        collections = knjson::Value::MakeArray();
    }
    auto metadata = child.ToJson();
    metadata.Set(L"rows", knjson::Value::MakeArray());
    metadata.Set(L"recordCount", knjson::Value(std::to_wstring(child.Rows.Items().size())));
    collections.Push(metadata);
    combined.Analysis.Set(L"collections", collections);
    auto diagnostics = combined.Analysis.Get(L"diagnostics");
    if (!diagnostics.IsArray())
    {
        diagnostics = knjson::Value::MakeArray();
    }
    for (auto diagnostic : child.Analysis.Get(L"diagnostics").Items())
    {
        diagnostic.Set(L"sourceCommand", knjson::Value(child.CommandId));
        diagnostics.Push(diagnostic);
    }
    combined.Analysis.Set(L"diagnostics", diagnostics);
    for (const auto &finding : child.Findings.Items())
    {
        combined.Findings.Push(finding);
    }
    for (const auto &limitation : child.Limitations.Items())
    {
        combined.Limitations.Push(limitation);
    }
    combined.Collected.Visited += child.Collected.Visited;
    combined.Collected.Read += child.Collected.Read;
    combined.Collected.Decoded += child.Collected.Decoded;
    combined.Collected.Classified += child.Collected.Classified;
    combined.Collected.Unknown += child.Collected.Unknown;
    combined.Collected.Unreadable += child.Collected.Unreadable;
    bool truncated = false;
    for (auto row : child.Rows.Items())
    {
        if (combined.Rows.Items().size() >= maxRows)
        {
            truncated = true;
            break;
        }
        row.Set(L"sourceCommand", knjson::Value(child.CommandId));
        combined.Rows.Push(row);
    }
    if (combined.State != Status::Success && combined.State != Status::Partial)
    {
        combined.Collected.Complete = false;
        return false;
    }
    if (HistoryCollectionTerminated(child.State))
    {
        combined.State = child.State;
        combined.Collected.Complete = false;
        combined.Collected.StopReason = child.Collected.StopReason.empty() || child.Collected.StopReason == L"NotCollected"
                                            ? StatusName(child.State) : child.Collected.StopReason;
        return false;
    }
    if (truncated || child.State != Status::Success || !child.Collected.Complete)
    {
        if (truncated || combined.State == Status::Success || combined.Collected.StopReason == L"NotCollected" ||
            combined.Collected.StopReason.empty())
        {
            combined.Collected.StopReason = truncated ? L"CompositeRowLimit" : L"ChildCollectionIncomplete";
        }
        combined.State = Status::Partial;
        combined.Collected.Complete = false;
    }
    return !truncated;
}
} // namespace kncore
