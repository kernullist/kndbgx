#pragma once
#include "CommandSpec.h"
#include "../core/ResultStore.h"
#include "../util/SnapshotStore.h"

namespace kncmd
{
// Append provenance and source rows, never joining by basename or assuming that
// a debugger observation and an event log share a host or a clock.
inline void AppendTimelineSources(Ctx &ctx)
{
    auto &out = ctx.Out.Details;
    size_t units = 0;
    const auto gap = [&](const std::wstring &source, const std::wstring &reason) {
        auto row = knjson::Value::MakeObject();
        row.Set(L"kind", knjson::Value(L"SourceUnavailableOrPartial"));
        row.Set(L"source", knjson::Value(source)); row.Set(L"reason", knjson::Value(reason));
        out.Rows.Push(row); out.Limitations.Push(row); ctx.Out.AddLine(source + L": " + reason);
        out.Collected.Complete = false; ++out.Collected.Unknown;
        if (out.State == kncore::Status::Success) out.State = kncore::Status::Partial;
    };
    const auto append = [&](const std::wstring &source, const std::wstring &collection, const knjson::Value &rows,
                            const knjson::Value &context, bool complete) {
        if (!complete) gap(source, collection + L": partial or unavailable source coverage");
        size_t index = 0;
        size_t notImported = 0;
        for (const auto &original : rows.Items()) {
            const bool event = collection == L"driver-timeline";
            const size_t originalIndex = index++;
            // Import only primary EVTX rows, not nested sources from a previous timeline,
            // and never drop them without recording the omission.
            if (event && original.Get(L"sourcePath").AsString(L"").empty()) { ++notImported; continue; }
            if (ctx.Session.Cancelled()) { out.State = kncore::Status::Cancelled; out.Collected.Complete = false; return; }
            size_t n = 0;
            if (out.Rows.Items().size() >= 8192 || !original.WriteStream([&](std::wstring_view s) {
                n += s.size(); return n <= 128 * 1024 && n + units <= 4 * 1024 * 1024;
            })) { gap(source, L"Timeline source-row budget reached"); break; }
            units += n;
            if (event) {
                auto row = original;
                row.Set(L"sourceResult", knjson::Value(source));
                row.Set(L"sourceRow", knjson::Value(static_cast<double>(originalIndex)));
                out.Rows.Push(row);
                if (originalIndex < 128) ctx.Out.AddLine(original.Get(L"kind").AsString(L"") + L" #" + original.Get(L"recordId").AsString(L"") + L" " + original.Get(L"reportedImage").AsString(L""));
                continue;
            }
            auto row = knjson::Value::MakeObject();
            const auto k = original.Get(L"kind").AsString(L"");
            const auto kind = collection == L"driver-audit" ? L"FileAuditNotLoad" : collection == L"etl-import" ? L"TraceMetadataNotLoad" :
                k == L"Module" ? L"ModulePresentNotLoadTime" : k == L"UnloadedDriver" ? L"UnloadHistoryRecord" : L"CollectionContext";
            row.Set(L"kind", knjson::Value(kind)); row.Set(L"source", knjson::Value(source));
            row.Set(L"collection", knjson::Value(collection)); row.Set(L"sourceRow", knjson::Value(static_cast<double>(originalIndex)));
            if (collection == L"etl-import" || collection == L"driver-audit") {
                row.Set(L"importSession", context);
                row.Set(L"sourceTarget", knjson::Value());
                row.Set(L"targetAssociation", knjson::Value(L"Unverified"));
            } else row.Set(L"sourceTarget", context);
            row.Set(L"originalRow", original); out.Rows.Push(row);
            if (index <= 8) ctx.Out.AddLine(std::wstring(kind) + L" " + source + L" / " + collection + L" #" + std::to_wstring(index - 1));
        }
        if (notImported) gap(source, collection + L": " + std::to_wstring(notImported) + L" row(s) from an earlier timeline were not imported");
    };
    for (size_t i = 2; i < ctx.Args.size() && out.State != kncore::Status::Cancelled; ++i) {
        const auto &arg = ctx.Args[i];
        if (arg.starts_with(L"snapshot:")) {
            kncore::Snapshot snapshot;
            if (knutil::LoadSnapshot(arg.substr(9), snapshot).State != kncore::Status::Success) { gap(arg, L"Invalid snapshot"); continue; }
            for (const auto name : {L"modules", L"unloaded-drivers"}) {
                auto it = snapshot.Collections.find(name);
                if (it == snapshot.Collections.end()) { gap(arg, std::wstring(name) + L": not captured"); continue; }
                const auto &manifest = snapshot.Metadata.Get(L"target");
                const auto &target = it->second.Get(L"target");
                if (!snapshot.Metadata.Get(L"targetStable").AsBool(true) ||
                    target.Get(L"sessionId").AsString(L"") != manifest.Get(L"sessionId").AsString(L"") ||
                    target.Get(L"targetGeneration").AsString(L"") != manifest.Get(L"targetGeneration").AsString(L"")) {
                    gap(arg, std::wstring(name) + L": collection target missing, unstable or inconsistent with snapshot; rows not attributed");
                    continue;
                }
                append(arg, name, it->second.Get(L"rows"), target,
                    it->second.Get(L"status").AsString(L"") == L"Success" && it->second.Get(L"coverage").Get(L"complete").AsBool(false));
            }
        } else {
            auto stored = kncore::Results().Find(arg);
            if (!stored) { gap(arg, L"Result not retained"); continue; }
            const auto &r = stored->Data;
            if (r.CommandId != L"driver-timeline" && r.CommandId != L"driver-audit" && r.CommandId != L"etl-import" && r.CommandId != L"!unloaded" && r.CommandId != L"lm") {
                gap(arg, L"Expected an EVTX timeline, ETL, audit, module or unloaded result"); continue;
            }
            append(arg, r.CommandId, r.Rows, r.Stamp.ToJson(), r.State == kncore::Status::Success && r.Collected.Complete);
        }
    }
}
}
