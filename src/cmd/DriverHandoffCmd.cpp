#include "IdaHandoff.h"
#include "../core/ResultStore.h"
#include "../core/ResultAddress.h"
#include "../util/SnapshotStore.h"
#include <algorithm>

namespace kncmd
{
namespace
{
using handoff::ModuleRange;

void EmitGap(Ctx &ctx, const std::wstring &reason, const std::wstring &detail = L"")
{
    auto row = knjson::Value::MakeObject();
    row.Set(L"kind", knjson::Value(L"HandoffGap"));
    row.Set(L"reason", knjson::Value(reason));
    if (!detail.empty())
    {
        row.Set(L"detail", knjson::Value(detail));
    }
    ctx.Out.Details.Rows.Push(row);
    ctx.Out.Details.Limitations.Push(row);
    ++ctx.Out.Details.Collected.Unknown;
}

} // namespace

// Exports one selected candidate as a human-readable summary and a versioned
// kndbgx.ida-handoff.v1 document. The file identity is exported only when the capture,
// the module instance and the loaded file bytes are all identified.
void DriverHandoffCommand(Ctx &ctx)
{
    auto &result = ctx.Out.Details;
    result.Source = L"Retained observation of the current capture";
    result.Consistency = L"Retained observation; no target read";

    std::vector<std::wstring> positional;
    std::wstring note;
    for (size_t i = 1; i < ctx.Args.size(); ++i)
    {
        if (_wcsicmp(ctx.Args[i].c_str(), L"/note") == 0 &&
            (ctx.Request == nullptr || i >= ctx.Request->Quoted.size() || !ctx.Request->Quoted[i]))
        {
            if (i + 1 >= ctx.Args.size() || ctx.Args[i + 1].size() > 1024)
            {
                ctx.Out.Fail(kncore::Status::InvalidInput, L"/note needs a value of up to 1024 characters");
                return;
            }
            note = ctx.Args[++i];
            continue;
        }
        positional.push_back(ctx.Args[i]);
    }
    if (positional.size() < 4 || positional.size() > 5)
    {
        ctx.Out.Fail(kncore::Status::InvalidInput,
                     L"Expected <result-id> <row-index> <bindings.json> <capture-file> [module-file]");
        return;
    }
    uint64_t rowIndex = 0;
    const auto subject = kncore::Results().Find(positional[0]);
    if (!subject)
    {
        ctx.Out.Fail(kncore::Status::InvalidInput, L"Select a retained result id");
        return;
    }
    if (!kncore::ParseUnsigned(positional[1], 10, &rowIndex) || rowIndex >= subject->Data.Rows.Items().size())
    {
        ctx.Out.Fail(kncore::Status::InvalidInput, L"Selected row index is outside the retained result");
        return;
    }
    const auto &selected = subject->Data.Rows.Items()[static_cast<size_t>(rowIndex)];
    const auto &stamp = subject->Data.Stamp;
    if (stamp.SessionId.empty() || !kncore::ResultHasTargetAddresses(subject->Data) || selected.Get(L"historical").AsBool(false) ||
        (subject->Data.State != kncore::Status::Success && subject->Data.State != kncore::Status::Partial) ||
        kncore::AddressFieldSpace(selected, L"address", L"virtual") != L"virtual")
    {
        ctx.Out.Fail(kncore::Status::InvalidInput, L"Select a virtual address from a valid target capture");
        return;
    }
    uint64_t address = 0;
    if (!handoff::ParseHexQuantity(selected.Get(L"baseAddress").AsString(L""), &address))
    {
        if (!handoff::ParseHexQuantity(selected.Get(L"address").AsString(L""), &address))
        {
            ctx.Out.Fail(kncore::Status::InvalidInput, L"The selected row carries no exportable virtual address");
            return;
        }
    }

    std::vector<unsigned char> bindingsBytes;
    std::wstring bindingsText;
    knjson::Value document;
    if (!knutil::ReadArtifact(positional[2], bindingsBytes, 1024 * 1024) || !knutil::StrictUtf8(bindingsBytes, bindingsText) ||
        !knjson::Parse(bindingsText, &document))
    {
        ctx.Out.Fail(kncore::Status::IOError, L"Binding input is unavailable, not UTF-8 or exceeds 1 MiB");
        return;
    }
    std::vector<handoff::Binding> bindings;
    std::wstring bindingReason;
    if (!handoff::ParseBindings(document, &bindings, &bindingReason))
    {
        ctx.Out.Fail(kncore::Status::InvalidInput, L"Binding input rejected: " + bindingReason);
        return;
    }
    for (const auto &binding : bindings)
    {
        if (!binding.Valid)
        {
            EmitGap(ctx, L"InvalidBindingRecord", binding.Reason);
        }
    }

    const auto stop = [&ctx]()
    {
        return ctx.Session.Cancelled() || (ctx.RequestCancelled && ctx.RequestCancelled()) ? ERROR_CANCELLED : ERROR_SUCCESS;
    };
    const auto captureHash = knutil::Sha256File(positional[3], stop);
    if (captureHash.State != kncore::Status::Success || !handoff::IsDigest(captureHash.Digest))
    {
        ctx.Out.Fail(kncore::Status::IOError, L"The selected capture file could not be hashed");
        return;
    }
    const auto bindingsDigest = knutil::Sha256Bytes(bindingsBytes);
    if (!handoff::IsDigest(bindingsDigest))
    {
        ctx.Out.Fail(kncore::Status::IOError, L"Binding input could not be hashed");
        return;
    }
    std::wstring moduleFileDigest;
    if (positional.size() > 4)
    {
        const auto moduleHash = knutil::Sha256File(positional[4], stop);
        if (moduleHash.State != kncore::Status::Success || !handoff::IsDigest(moduleHash.Digest))
        {
            ctx.Out.Fail(kncore::Status::IOError, L"The selected module file could not be hashed");
            return;
        }
        moduleFileDigest = moduleHash.Digest;
    }

    // Module ranges of the same capture. A different capture cannot place this address.
    // Keep the owners alive while consuming row pointers, even if the store evicts a result.
    const auto retained = kncore::Results().List();
    std::vector<const knjson::Value *> capturedRows;
    std::vector<ModuleRange> ranges;
    for (const auto &stored : retained)
    {
        if (stored == nullptr || stored->Data.Stamp != stamp ||
            (stored->Data.State != kncore::Status::Success && stored->Data.State != kncore::Status::Partial))
        {
            continue;
        }
        capturedRows.push_back(&stored->Data.Rows);
        if (stored->Data.CommandId != L"lm" || stored->Data.State != kncore::Status::Success || !stored->Data.Collected.Complete)
        {
            continue;
        }
        for (const auto &row : stored->Data.Rows.Items())
        {
            if (row.Get(L"kind").AsString(L"") != L"Module")
            {
                continue;
            }
            uint64_t base = 0;
            uint64_t size = 0;
            if (!handoff::ParseHexQuantity(row.Get(L"base").AsString(L""), &base) ||
                !kncore::ParseUnsigned(row.Get(L"size").AsString(L""), 10, &size) || size == 0)
            {
                continue;
            }
            ranges.push_back({base, size, row.Get(L"moduleIdentity").AsString(L""),
                              row.Get(L"name").AsString(L""), row.Get(L"timestamp").AsString(L"")});
        }
    }

    ModuleRange module;
    std::wstring rangeReason;
    const bool unique = handoff::UniqueModuleRange(ranges, address, &module, &rangeReason);
    if (!unique)
    {
        EmitGap(ctx, rangeReason, handoff::FormatHexQuantity(address));
    }

    handoff::HandoffPlan plan;
    const auto captureId = stamp.SessionId + L":" + std::to_wstring(stamp.TargetGeneration) + L":" + std::to_wstring(stamp.StopEpoch);
    if (unique)
    {
        plan = handoff::PlanHandoff(address, module, bindings, captureHash.Digest, moduleFileDigest);
        if (plan.FileBound)
        {
            const auto &entry = document.Get(L"bindings").Items()[plan.BindingIndex];
            const auto &id = bindings[plan.BindingIndex].CaptureId;
            const auto &target = entry.Get(L"targetId");
            if ((id != captureId && id != subject->Id) || (!target.IsNull() && target.AsString(L"") != stamp.SessionId))
            {
                plan.FileBound = false;
                plan.Reason = L"CaptureIdentityMismatch";
            }
        }
        if (!plan.FileBound)
        {
            EmitGap(ctx, plan.Reason, handoff::FormatHexQuantity(address));
        }
    }
    else
    {
        plan.Reason = rangeReason;
    }

    // The capture's own reads are the evidence of what was acquired: a mapper candidate row
    // carries no bytes, so its result alone cannot show which ranges were read.
    bool truncated = false;
    auto rangesRead = handoff::AcquiredRangesOf(capturedRows, &truncated);
    if (truncated)
    {
        EmitGap(ctx, L"AcquiredRangeLimit", L"Only the first 64 merged virtual memory ranges are exported");
    }
    std::wstring rangeProblem;
    if (!handoff::ValidateReadRanges(rangesRead, &rangeProblem))
    {
        EmitGap(ctx, rangeProblem, L"Acquired byte ranges were rejected");
        rangesRead.clear();
    }
    if (rangesRead.empty())
    {
        // A capture without retained memory reads is reported as an explicit limitation
        // instead of leaving an empty range list that reads like a clean capture.
        auto limitation = knjson::Value::MakeObject();
        limitation.Set(L"kind", knjson::Value(L"HandoffLimitation"));
        limitation.Set(L"reason", knjson::Value(L"NoAcquiredByteRangesInCapture"));
        limitation.Set(L"detail",
                       knjson::Value(L"The capture retained no virtual memory read row, so no acquired range can be exported"));
        result.Rows.Push(limitation);
        result.Limitations.Push(limitation);
    }

    auto summary = knjson::Value::MakeObject();
    summary.Set(L"kind", knjson::Value(L"HandoffSummary"));
    summary.Set(L"resultId", knjson::Value(subject->Id));
    summary.Set(L"row", knjson::Value(static_cast<double>(rowIndex)));
    summary.Set(L"rowKind", knjson::Value(selected.Get(L"kind").AsString(L"")));
    summary.Set(L"address", knjson::Value(handoff::FormatHexQuantity(address)));
    summary.Set(L"moduleBase", unique ? knjson::Value(handoff::FormatHexQuantity(module.Base)) : knjson::Value());
    summary.Set(L"imageSize", unique ? knjson::Value(handoff::FormatHexQuantity(module.Size)) : knjson::Value());
    summary.Set(L"moduleIdentity", !unique || module.Identity.empty() ? knjson::Value() : knjson::Value(module.Identity));
    summary.Set(L"fileBound", knjson::Value(plan.FileBound));
    summary.Set(L"rva", plan.FileBound ? knjson::Value(handoff::FormatHexQuantity(plan.Rva)) : knjson::Value());
    summary.Set(L"fileSha256", plan.FileBound ? knjson::Value(moduleFileDigest) : knjson::Value());
    summary.Set(L"bindingDecision", knjson::Value(plan.Reason));
    summary.Set(L"acquiredRangeCount", knjson::Value(static_cast<double>(rangesRead.size())));
    summary.Set(L"note", note.empty() ? knjson::Value(L"") : knjson::Value(note));
    summary.Set(L"interpretation",
        knjson::Value(L"An unbound candidate is handed off by capture address and the capture's acquired ranges only. Unread bytes "
                      L"are never reported as acquired"));
    result.Rows.Push(summary);

    auto sources = knjson::Value::MakeArray();
    auto captureSource = knjson::Value::MakeObject();
    captureSource.Set(L"inputSha256", knjson::Value(captureHash.Digest));
    captureSource.Set(L"collection", knjson::Value(subject->Data.CommandId.empty() ? L"unknown" : subject->Data.CommandId));
    captureSource.Set(L"row", knjson::Value(static_cast<double>(rowIndex)));
    sources.Push(captureSource);
    auto handoffDoc = knjson::Value::MakeObject();
    handoffDoc.Set(L"schema", knjson::Value(L"kndbgx.ida-handoff.v1"));
    handoffDoc.Set(L"captureId", knjson::Value(plan.FileBound ? bindings[plan.BindingIndex].CaptureId
                                                              : captureId));
    handoffDoc.Set(L"observedAt", knjson::Value());
    handoffDoc.Set(L"address", knjson::Value(handoff::FormatHexQuantity(address)));
    auto rangeArray = knjson::Value::MakeArray();
    for (const auto &range : rangesRead)
    {
        auto entry = knjson::Value::MakeObject();
        entry.Set(L"start", knjson::Value(handoff::FormatHexQuantity(range.Start)));
        entry.Set(L"size", knjson::Value(handoff::FormatHexQuantity(range.Size)));
        rangeArray.Push(entry);
    }
    handoffDoc.Set(L"readRanges", rangeArray);
    if (plan.FileBound)
    {
        auto bindingSource = knjson::Value::MakeObject();
        bindingSource.Set(L"inputSha256", knjson::Value(bindingsDigest));
        bindingSource.Set(L"collection", knjson::Value(L"bindings"));
        bindingSource.Set(L"row", knjson::Value(static_cast<double>(plan.BindingIndex)));
        sources.Push(bindingSource);
        auto file = knjson::Value::MakeObject();
        file.Set(L"sha256", knjson::Value(moduleFileDigest));
        file.Set(L"moduleBase", knjson::Value(handoff::FormatHexQuantity(module.Base)));
        file.Set(L"imageSize", knjson::Value(handoff::FormatHexQuantity(module.Size)));
        file.Set(L"rva", knjson::Value(handoff::FormatHexQuantity(plan.Rva)));
        file.Set(L"bindingSource", knjson::Value(1.0));
        handoffDoc.Set(L"file", file);
    }
    handoffDoc.Set(L"sources", sources);
    handoffDoc.Set(L"note", note.empty() ? knjson::Value(L"") : knjson::Value(note));
    if (!result.Analysis.IsObject())
    {
        result.Analysis = knjson::Value::MakeObject();
    }
    result.Analysis.Set(L"idaHandoff", handoffDoc);

    for (size_t i = 0; i < std::min<size_t>(result.Rows.Items().size(), 16); ++i)
    {
        ctx.Out.AddLine(result.Rows.Items()[i].Write());
    }
    ctx.Out.AddLine(L"[driver-handoff] address=" + handoff::FormatHexQuantity(address) +
                    L" fileBound=" + (plan.FileBound ? std::wstring(L"true") : std::wstring(L"false")) + L" decision=" + plan.Reason);
    result.Collected.Complete = result.Collected.Unknown == 0 && result.State == kncore::Status::Success;
    result.Collected.StopReason = result.Collected.Complete ? L"EndOfHandoff" : L"UnboundCandidateOrMissingInput";
    if (!result.Collected.Complete && result.State == kncore::Status::Success)
    {
        result.State = kncore::Status::Partial;
    }
}
} // namespace kncmd
