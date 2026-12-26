#include "AddressEvidence.h"
#include "../core/ResultAction.h"
#include <algorithm>

namespace kncmd
{
namespace
{
using evidence::CandidateRange;
using evidence::ReferenceHit;

// The candidate is only navigable while the retained capture is the current one.
bool NavigationAllowed(const kncore::Result &source, const kncore::SessionStamp &current)
{
    return kncore::ResultHasTargetAddresses(source) && source.Stamp == current;
}

void EmitGap(Ctx &ctx, const std::wstring &reason, const std::wstring &detail = L"")
{
    auto row = knjson::Value::MakeObject();
    row.Set(L"kind", knjson::Value(L"AddressEvidenceGap"));
    row.Set(L"reason", knjson::Value(reason));
    if (!detail.empty())
    {
        row.Set(L"detail", knjson::Value(detail));
    }
    ctx.Out.Details.Rows.Push(row);
    ctx.Out.Details.Limitations.Push(row);
    ++ctx.Out.Details.Collected.Unknown;
}

void EmitContradiction(Ctx &ctx, const std::wstring &reason, const std::wstring &detail)
{
    auto row = knjson::Value::MakeObject();
    row.Set(L"kind", knjson::Value(L"AddressContradiction"));
    row.Set(L"reason", knjson::Value(reason));
    row.Set(L"detail", knjson::Value(detail));
    ctx.Out.Details.Rows.Push(row);
}
} // namespace

// Expands one mapper candidate row into the same-capture references that name an
// address inside its range. Absence of a reference is reported as an absence of
// observation, not as a clean result.
void DriverAddressCommand(Ctx &ctx)
{
    auto &result = ctx.Out.Details;
    result.Source = L"Retained results of the current capture";
    result.Consistency = L"Retained observations; no target read";

    uint64_t rowIndex = 0;
    const auto subject = kncore::Results().Find(ctx.Args[1]);
    if (!subject)
    {
        ctx.Out.Fail(kncore::Status::InvalidInput, L"Select a retained mapper result id");
        return;
    }
    if (subject->Data.CommandId != L"!mapper" || !evidence::UsableAddressSource(subject->Data))
    {
        ctx.Out.Fail(kncore::Status::InvalidInput, L"Expected a retained !mapper result");
        return;
    }
    if (!kncore::ParseUnsigned(ctx.Args[2], 10, &rowIndex) || rowIndex >= subject->Data.Rows.Items().size())
    {
        ctx.Out.Fail(kncore::Status::InvalidInput, L"Candidate row index is outside the retained result");
        return;
    }
    const auto &candidate = subject->Data.Rows.Items()[static_cast<size_t>(rowIndex)];
    const auto range = evidence::CandidateFromRow(candidate);
    const auto current = ctx.ExpectedStamp != nullptr ? *ctx.ExpectedStamp : ctx.Session.RefreshStamp();

    auto subjectRow = knjson::Value::MakeObject();
    subjectRow.Set(L"kind", knjson::Value(L"AddressEvidenceSubject"));
    subjectRow.Set(L"resultId", knjson::Value(subject->Id));
    subjectRow.Set(L"row", knjson::Value(static_cast<double>(rowIndex)));
    subjectRow.Set(L"baseAddress", knjson::Value(kncore::Hex(range.Base)));
    subjectRow.Set(L"rangeSize", range.Usable ? knjson::Value(std::to_wstring(range.Size)) : knjson::Value());
    subjectRow.Set(L"rangeSource", knjson::Value(range.Reason));
    subjectRow.Set(L"rangeSizeFromPeImage", knjson::Value(range.SizeFromPeImage));
    subjectRow.Set(L"moduleOwnership", candidate.Get(L"moduleOwnership"));
    subjectRow.Set(L"inLoadedModuleList", candidate.Get(L"inLoadedModuleList"));
    subjectRow.Set(L"pageExecutable", candidate.Get(L"pageExecutable"));
    subjectRow.Set(L"pageWritable", candidate.Get(L"pageWritable"));
    const bool navigable = range.Usable && NavigationAllowed(subject->Data, current);
    result.Analysis = knjson::Value::MakeObject();
    result.Analysis.Set(L"captureIsCurrent", knjson::Value(navigable));
    result.Analysis.Set(L"sourceTarget", subject->Data.Stamp.ToJson());
    subjectRow.Set(L"navigable", knjson::Value(navigable));
    subjectRow.Set(L"navigationReason", knjson::Value(!range.Usable ? L"CandidateRangeUnusable" : navigable ? L"CaptureIsCurrentTarget"
                                                              : L"Retained capture is not the current target"));
    subjectRow.Set(L"interpretation",
        knjson::Value(L"Address references are separate observations of the same capture; they are not execution history"));
    result.Rows.Push(subjectRow);

    if (!range.Usable)
    {
        EmitGap(ctx, L"CandidateRangeUnusable", range.Reason);
        auto verdict = knjson::Value::MakeObject();
        verdict.Set(L"kind", knjson::Value(L"AddressEvidenceVerdict"));
        verdict.Set(L"verdict", knjson::Value(L"UnusableCandidateRange"));
        verdict.Set(L"referenceCount", knjson::Value(0.0));
        verdict.Set(L"independentReferenceCount", knjson::Value(0.0));
        result.Rows.Push(verdict);
        result.Collected.Complete = false;
        result.State = kncore::Status::Partial;
        result.Collected.StopReason = L"CandidateRangeUnusable";
        ctx.Out.AddLine(L"[driver-address] candidate range unusable: " + range.Reason);
        return;
    }

    std::vector<std::pair<std::wstring, std::shared_ptr<const kncore::StoredResult>>> sources;
    if (ctx.Args.size() > 3)
    {
        for (size_t i = 3; i < ctx.Args.size(); ++i)
        {
            auto stored = kncore::Results().Find(ctx.Args[i]);
            if (!stored)
            {
                EmitGap(ctx, L"SourceNotRetained", ctx.Args[i]);
                continue;
            }
            if (stored->Data.Stamp != subject->Data.Stamp)
            {
                EmitGap(ctx, L"SourceCaptureMismatch", ctx.Args[i]);
                continue;
            }
            if (stored->Id == subject->Id || !evidence::UsableAddressSource(stored->Data))
            {
                EmitGap(ctx, L"SourceObservationUnavailable", ctx.Args[i]);
                continue;
            }
            if (stored->Data.State == kncore::Status::Partial)
            {
                EmitGap(ctx, L"SourceObservationPartial", ctx.Args[i]);
            }
            sources.emplace_back(ctx.Args[i], std::move(stored));
        }
    }
    else
    {
        for (const auto &stored : kncore::Results().List())
        {
            sources.emplace_back(stored->Id, stored);
        }
    }

    const auto hits = evidence::ReferencesInRange(sources, *subject, range, subject->Data.Stamp);
    size_t independent = 0;
    size_t duplicates = 0;
    for (const auto &hit : hits)
    {
        auto row = knjson::Value::MakeObject();
        row.Set(L"kind", knjson::Value(L"AddressReference"));
        row.Set(L"resultId", knjson::Value(hit.ResultId));
        row.Set(L"row", knjson::Value(static_cast<double>(hit.RowIndex)));
        row.Set(L"rowKind", knjson::Value(hit.RowKind));
        row.Set(L"family", knjson::Value(hit.Family));
        row.Set(L"field", knjson::Value(hit.Field));
        row.Set(L"address", knjson::Value(kncore::Hex(hit.Address)));
        row.Set(L"offsetFromCandidateBase", knjson::Value(kncore::Hex(hit.Offset)));
        row.Set(L"ownership", knjson::Value(hit.Ownership));
        row.Set(L"module", hit.Module.empty() ? knjson::Value() : knjson::Value(hit.Module));
        row.Set(L"moduleIdentity", hit.ModuleIdentity.empty() ? knjson::Value() : knjson::Value(hit.ModuleIdentity));
        row.Set(L"routineValue", knjson::Value(hit.RoutineValue));
        row.Set(L"duplicate", knjson::Value(hit.Duplicate));
        row.Set(L"ownershipDerived", knjson::Value(evidence::OwnershipDerived(hit.Ownership)));
        row.Set(L"independent", knjson::Value(hit.RoutineValue && !hit.Duplicate));
        row.Set(L"interpretation",
            knjson::Value(L"A recorded routine value in this range is a reference observation, not a call and not execution"));
        result.Rows.Push(row);
        if (hit.RoutineValue && !hit.Duplicate)
        {
            ++independent;
        }
        if (hit.Duplicate)
        {
            ++duplicates;
        }
    }

    // Contradicting evidence stays on the same screen as the supporting rows.
    const auto ownership = candidate.Get(L"moduleOwnership").AsString(L"");
    if (ownership == L"No loaded module owns the range")
    {
        // This is the only ownership text that establishes the absence claim.
    }
    else
    {
        EmitContradiction(ctx, L"CandidateInsideKnownModuleOrUnverified", ownership);
    }
    if (candidate.Get(L"pageExecutable").AsBool(true) == false && !candidate.Get(L"pageExecutable").IsNull())
    {
        EmitContradiction(ctx, L"CandidatePageNotExecutable", L"pageExecutable is false for the candidate range");
    }
    std::set<std::wstring> owners;
    for (const auto &source : sources)
    {
        if (source.second == nullptr || source.second->Data.Stamp != subject->Data.Stamp ||
            !evidence::UsableAddressSource(source.second->Data) || source.second->Data.CommandId != L"lm")
        {
            continue;
        }
        for (const auto &row : source.second->Data.Rows.Items())
        {
            if (row.Get(L"kind").AsString(L"") != L"Module")
            {
                continue;
            }
            uint64_t base = 0;
            uint64_t size = 0;
            if (!evidence::ParseQuantity(row.Get(L"base").AsString(L""), &base) ||
                !evidence::ParseCount(row.Get(L"size").AsString(L""), &size) || size == 0 || base > UINT64_MAX - size)
            {
                continue;
            }
            if (range.Base < base + size && base < range.Base + range.Size)
            {
                owners.insert(kncore::Hex(base) + L":" + kncore::Hex(size) + L":" + row.Get(L"moduleIdentity").AsString(L"") +
                              L":" + row.Get(L"name").AsString(L""));
            }
        }
    }
    if (!owners.empty())
    {
        EmitContradiction(ctx, owners.size() > 1 ? L"OverlappingModuleOwners" : L"KnownModuleOverlap",
                          std::to_wstring(owners.size()) + L" module ranges overlap the candidate");
    }

    auto verdict = knjson::Value::MakeObject();
    verdict.Set(L"kind", knjson::Value(L"AddressEvidenceVerdict"));
    verdict.Set(L"verdict", knjson::Value(hits.empty() ? L"NoReferenceObserved" : L"ReferencesObserved"));
    verdict.Set(L"referenceCount", knjson::Value(static_cast<double>(hits.size())));
    verdict.Set(L"independentReferenceCount", knjson::Value(static_cast<double>(independent)));
    verdict.Set(L"duplicateReferenceCount", knjson::Value(static_cast<double>(duplicates)));
    verdict.Set(L"interpretation",
        knjson::Value(L"No reference observation is not evidence of a clean range, and a reference is not execution"));
    result.Rows.Push(verdict);

    // Every selected source must have been retained for the expansion to count as complete.
    result.Collected.Complete = result.State == kncore::Status::Success && result.Collected.Unknown == 0;
    if (!result.Collected.Complete && result.State == kncore::Status::Success)
    {
        result.State = kncore::Status::Partial;
        result.Collected.StopReason = L"UnretainedSourceOrUnknownReference";
    }

    for (size_t i = 0; i < std::min<size_t>(result.Rows.Items().size(), 64); ++i)
    {
        ctx.Out.AddLine(result.Rows.Items()[i].Write());
    }
    ctx.Out.AddLine(L"[driver-address] references=" + std::to_wstring(hits.size()) + L" independent=" +
                    std::to_wstring(independent) + L" duplicates=" + std::to_wstring(duplicates) +
                    L" navigable=" + (navigable ? std::wstring(L"true") : std::wstring(L"false")));
}
} // namespace kncmd
