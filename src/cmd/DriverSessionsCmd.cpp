#include "SessionCompare.h"
#include "../core/ResultStore.h"
#include "../util/SnapshotStore.h"
#include <map>

namespace kncmd
{
namespace
{
using sessions::HandleChange;
using sessions::HandleObservation;
using sessions::HandlePhase;

constexpr size_t PhaseCount = 3;
constexpr const wchar_t *PhaseNames[PhaseCount] = {L"before", L"during", L"after"};

struct PhaseInputs
{
    std::vector<kncore::Snapshot> Snapshots;
    std::vector<std::wstring> SnapshotPaths;
    std::vector<std::shared_ptr<const kncore::StoredResult>> Results;
    std::vector<std::wstring> ResultIds;
};

struct SessionSpec
{
    std::wstring Role;
    std::wstring WindowsBuild;
    std::wstring GameVersion;
    std::wstring AntiCheatVersion;
    std::wstring TargetPid;
    std::wstring TargetCreateTime;
    PhaseInputs Phases[PhaseCount];
    bool SnapshotsUsable = false;
    std::wstring SnapshotGap;
};

void EmitGap(Ctx &ctx, const std::wstring &role, const std::wstring &reason, const std::wstring &detail = L"")
{
    auto row = knjson::Value::MakeObject();
    row.Set(L"kind", knjson::Value(L"SessionComparisonGap"));
    row.Set(L"role", knjson::Value(role));
    row.Set(L"reason", knjson::Value(reason));
    if (!detail.empty())
    {
        row.Set(L"detail", knjson::Value(detail));
    }
    ctx.Out.Details.Rows.Push(row);
    ctx.Out.Details.Limitations.Push(row);
    ++ctx.Out.Details.Collected.Unknown;
}

// A phase is only comparable against another phase when the same stop's process
// list resolves the owner instance. Rows that cannot be resolved stay visible.
HandlePhase BuildHandlePhase(const PhaseInputs &inputs, const std::vector<knjson::Value> &processRows,
                             const std::wstring &targetPid, const std::wstring &targetCreateTime)
{
    HandlePhase phase;
    for (size_t index = 0; index < inputs.Results.size(); ++index)
    {
        const auto &stored = inputs.Results[index];
        phase.InputPresent = true;
        const auto command = stored->Data.CommandId;
        if (command != L"!handles")
        {
            phase.Excluded.push_back({inputs.ResultIds[index], 0, L"NotAHandleResult:" + command});
            continue;
        }
        if (stored->Data.State == kncore::Status::Unavailable || stored->Data.State == kncore::Status::Unsupported)
        {
            phase.Reason = L"LiveHandlesUnavailable";
            continue;
        }
        if (phase.Reason.empty() || phase.Reason == L"LiveHandlesUnavailable")
        {
            phase.Reason = L"LiveHandlesComparable";
        }
        const auto &rows = stored->Data.Rows.Items();
        for (size_t rowIndex = 0; rowIndex < rows.size(); ++rowIndex)
        {
            uint32_t mask = 0;
            std::wstring reason;
            if (!sessions::HandleRowUsable(rows[rowIndex], targetPid, targetCreateTime, &mask, &reason))
            {
                phase.Excluded.push_back({inputs.ResultIds[index], rowIndex, reason});
                continue;
            }
            HandleObservation observation;
            observation.ResultId = inputs.ResultIds[index];
            observation.RowIndex = rowIndex;
            observation.OwnerPid = rows[rowIndex].Get(L"ownerPid").AsString(L"");
            observation.GrantedAccess = mask;
            if (observation.OwnerPid.empty() ||
                !sessions::ResolveOwner(processRows, observation.OwnerPid, &observation.OwnerCreateTime))
            {
                phase.Excluded.push_back({inputs.ResultIds[index], rowIndex, L"OwnerInstanceUnresolved"});
                continue;
            }
            phase.Observations.push_back(std::move(observation));
        }
    }
    phase.Comparable = phase.InputPresent && phase.Reason == L"LiveHandlesComparable";
    if (!phase.InputPresent)
    {
        phase.Reason = L"NoHandleInput";
    }
    return phase;
}

std::vector<knjson::Value> ProcessRowsOf(const PhaseInputs &inputs)
{
    std::vector<knjson::Value> rows;
    for (const auto &snapshot : inputs.Snapshots)
    {
        const auto found = snapshot.Collections.find(L"processes");
        if (found == snapshot.Collections.end())
        {
            continue;
        }
        for (const auto &row : found->second.Get(L"rows").Items())
        {
            rows.push_back(row);
        }
    }
    return rows;
}
} // namespace

// Compares the before/during/after phases of an investigation session against a
// control session. A permission is not a read and no cheat verdict is produced.
void DriverSessionsCommand(Ctx &ctx)
{
    auto &result = ctx.Out.Details;
    result.Source = L"Snapshot artifacts and retained handle results";
    result.Consistency = L"Per-collector captures; not atomic across phases";

    knjson::Value plan;
    if (!knutil::ReadArtifactJson(ctx.Args[1], plan))
    {
        ctx.Out.Fail(kncore::Status::IOError, L"Session plan is unavailable, not UTF-8 or exceeds 1 MiB");
        return;
    }
    if (plan.Get(L"schema").AsString(L"") != L"kndbgx.session-compare.v1" || !plan.Get(L"sessions").IsArray() ||
        plan.Get(L"sessions").Items().empty() || plan.Get(L"sessions").Items().size() > 8)
    {
        ctx.Out.Fail(kncore::Status::InvalidInput, L"Expected 1 to 8 sessions in a kndbgx.session-compare.v1 plan");
        return;
    }

    std::vector<SessionSpec> specs;
    std::set<std::wstring> roles;
    for (const auto &entry : plan.Get(L"sessions").Items())
    {
        SessionSpec spec;
        spec.Role = entry.Get(L"role").AsString(L"");
        spec.WindowsBuild = entry.Get(L"windowsBuild").AsString(L"");
        spec.GameVersion = entry.Get(L"gameVersion").AsString(L"");
        spec.AntiCheatVersion = entry.Get(L"antiCheatVersion").AsString(L"");
        spec.TargetPid = entry.Get(L"targetPid").AsString(L"");
        spec.TargetCreateTime = entry.Get(L"targetCreateTime").AsString(L"");
        if (spec.Role.empty() || spec.Role.size() > 64 || !roles.insert(spec.Role).second)
        {
            ctx.Out.Fail(kncore::Status::InvalidInput, L"Each session needs a unique, non-empty role");
            return;
        }
        if (spec.TargetPid.empty() || spec.TargetCreateTime.empty())
        {
            ctx.Out.Fail(kncore::Status::InvalidInput, L"Each session needs the game process instance (targetPid and targetCreateTime)");
            return;
        }
        const auto &phases = entry.Get(L"phases");
        if (!phases.IsObject())
        {
            ctx.Out.Fail(kncore::Status::InvalidInput, L"Each session needs before, during and after phase inputs");
            return;
        }
        for (size_t phase = 0; phase < PhaseCount; ++phase)
        {
            const auto &list = phases.Get(PhaseNames[phase]);
            if (!list.IsArray() || list.Items().size() > 8)
            {
                ctx.Out.Fail(kncore::Status::InvalidInput, std::wstring(L"Phase ") + PhaseNames[phase] + L" needs up to 8 inputs");
                return;
            }
            for (const auto &token : list.Items())
            {
                const auto text = token.AsString(L"");
                if (text.empty())
                {
                    ctx.Out.Fail(kncore::Status::InvalidInput, L"Phase inputs must be snapshot directories or retained result ids");
                    return;
                }
                if (text.starts_with(L"snapshot:"))
                {
                    kncore::Snapshot snapshot;
                    if (knutil::LoadSnapshot(text.substr(9), snapshot).State != kncore::Status::Success)
                    {
                        EmitGap(ctx, spec.Role, L"InvalidSnapshot", text);
                        continue;
                    }
                    spec.Phases[phase].Snapshots.push_back(std::move(snapshot));
                    spec.Phases[phase].SnapshotPaths.push_back(text.substr(9));
                }
                else
                {
                    auto stored = kncore::Results().Find(text);
                    if (!stored)
                    {
                        EmitGap(ctx, spec.Role, L"SourceNotRetained", text);
                        continue;
                    }
                    spec.Phases[phase].Results.push_back(std::move(stored));
                    spec.Phases[phase].ResultIds.push_back(text);
                }
            }
        }
        // Every phase of one session must describe the same target generation.
        std::set<std::wstring> identities;
        bool stable = true;
        for (size_t phase = 0; phase < PhaseCount; ++phase)
        {
            for (const auto &snapshot : spec.Phases[phase].Snapshots)
            {
                identities.insert(snapshot.Metadata.Get(L"target").Get(L"sessionId").AsString(L"") + L":" +
                                  snapshot.Metadata.Get(L"target").Get(L"targetGeneration").AsString(L""));
                stable = stable && snapshot.Metadata.Get(L"targetStable").AsBool(true);
            }
        }
        spec.SnapshotsUsable = !identities.empty() && identities.size() == 1 && stable;
        if (!identities.empty() && !spec.SnapshotsUsable)
        {
            spec.SnapshotGap = identities.size() != 1 ? L"SnapshotTargetMismatch" : L"SnapshotCrossedTargetGeneration";
        }
        specs.push_back(std::move(spec));
    }

    struct ChangeKey
    {
        std::wstring Collector;
        std::wstring Key;
        std::wstring State;
    };
    auto compare = [](const ChangeKey &left, const ChangeKey &right)
    {
        return left.Collector < right.Collector || (left.Collector == right.Collector &&
            (left.Key < right.Key || (left.Key == right.Key && left.State < right.State)));
    };

    // The subject session is declared, never inferred from input order: listing the control
    // session first must not turn its changes into the investigation's and vice versa.
    std::vector<SessionSpec> ordered;
    for (const auto &spec : specs)
    {
        if (spec.Role == L"investigation")
        {
            ordered.push_back(spec);
        }
    }
    if (ordered.empty())
    {
        ctx.Out.Fail(kncore::Status::InvalidInput,
                     L"Declare exactly one session with role \"investigation\"; the other sessions are control sessions");
        return;
    }
    for (const auto &spec : specs)
    {
        if (spec.Role != L"investigation")
        {
            ordered.push_back(spec);
        }
    }
    const auto &investigation = ordered.front();
    std::set<ChangeKey, decltype(compare)> controlChanges(compare);
    for (size_t index = 1; index < ordered.size(); ++index)
    {
        const auto &control = ordered[index];
        if (!control.SnapshotsUsable)
        {
            continue;
        }
        for (size_t phase = 0; phase + 1 < PhaseCount; ++phase)
        {
            if (control.Phases[phase].Snapshots.empty() || control.Phases[phase + 1].Snapshots.empty())
            {
                continue;
            }
            const auto diff = kncore::DiffSnapshots(control.Phases[phase].Snapshots.front(),
                                                    control.Phases[phase + 1].Snapshots.front());
            for (const auto &row : diff.Rows.Items())
            {
                if (row.Get(L"state").AsString(L"") == L"Unchanged")
                {
                    continue;
                }
                controlChanges.insert({row.Get(L"collector").AsString(L""), row.Get(L"key").AsString(L""),
                                       row.Get(L"state").AsString(L"")});
            }
        }
    }

    // The normal baseline is comparable only when every control session declares the same
    // Windows build, game version and anti-cheat version as the subject session.
    bool comparable = ordered.size() >= 2;
    for (size_t index = 1; index < ordered.size() && comparable; ++index)
    {
        comparable = sessions::BaselineComparable(investigation.WindowsBuild, investigation.GameVersion,
                                                 investigation.AntiCheatVersion, ordered[index].WindowsBuild,
                                                 ordered[index].GameVersion, ordered[index].AntiCheatVersion);
    }
    for (const auto &spec : ordered)
    {
        auto version = knjson::Value::MakeObject();
        version.Set(L"kind", knjson::Value(L"SessionVersion"));
        version.Set(L"role", knjson::Value(spec.Role));
        version.Set(L"windowsBuild", spec.WindowsBuild.empty() ? knjson::Value() : knjson::Value(spec.WindowsBuild));
        version.Set(L"gameVersion", spec.GameVersion.empty() ? knjson::Value() : knjson::Value(spec.GameVersion));
        version.Set(L"antiCheatVersion", spec.AntiCheatVersion.empty() ? knjson::Value() : knjson::Value(spec.AntiCheatVersion));
        version.Set(L"targetPid", knjson::Value(spec.TargetPid));
        version.Set(L"targetCreateTime", knjson::Value(spec.TargetCreateTime));
        version.Set(L"normalBaselineComparable", knjson::Value(comparable));
        result.Rows.Push(version);
        if (!comparable)
        {
            EmitGap(ctx, spec.Role, ordered.size() < 2 ? L"NoControlSession" : L"VersionCombinationNotComparable",
                    ordered.size() < 2
                        ? L"Only the investigation session was declared, so no control comparison is available"
                        : L"A normal-baseline match is withheld while a build, game or anti-cheat version differs or is unknown");
        }
        if (!spec.SnapshotsUsable)
        {
            EmitGap(ctx, spec.Role, spec.SnapshotGap.empty() ? L"NoSnapshotInput" : spec.SnapshotGap);
        }
        for (size_t phase = 0; phase < PhaseCount; ++phase)
        {
            // The declared extra captures stay visible even though the phase comparison uses the first one.
            if (spec.Phases[phase].Snapshots.size() > 1)
            {
                auto row = knjson::Value::MakeObject();
                row.Set(L"kind", knjson::Value(L"SessionComparisonLimitation"));
                row.Set(L"role", knjson::Value(spec.Role));
                row.Set(L"phase", knjson::Value(PhaseNames[phase]));
                row.Set(L"reason", knjson::Value(L"ExtraSnapshotsNotCompared"));
                row.Set(L"declaredSnapshots", knjson::Value(static_cast<double>(spec.Phases[phase].Snapshots.size())));
                row.Set(L"detail", knjson::Value(L"Only the first snapshot declared for this phase is compared"));
                result.Rows.Push(row);
                result.Limitations.Push(row);
            }
        }

        std::vector<HandlePhase> handlePhases;
        for (size_t phase = 0; phase < PhaseCount; ++phase)
        {
            handlePhases.push_back(BuildHandlePhase(spec.Phases[phase], ProcessRowsOf(spec.Phases[phase]),
                                                    spec.TargetPid, spec.TargetCreateTime));
            if (!handlePhases.back().Excluded.empty())
            {
                for (const auto &excluded : handlePhases.back().Excluded)
                {
                    auto row = knjson::Value::MakeObject();
                    row.Set(L"kind", knjson::Value(L"SessionHandleExclusion"));
                    row.Set(L"role", knjson::Value(spec.Role));
                    row.Set(L"phase", knjson::Value(PhaseNames[phase]));
                    row.Set(L"resultId", knjson::Value(excluded.ResultId));
                    row.Set(L"row", knjson::Value(static_cast<double>(excluded.RowIndex)));
                    row.Set(L"reason", knjson::Value(excluded.Reason));
                    row.Set(L"countsAsPermissionChange", knjson::Value(false));
                    result.Rows.Push(row);
                    ++result.Collected.Unknown;
                }
            }
        }
        for (size_t phase = 0; phase + 1 < PhaseCount; ++phase)
        {
            const auto transition = std::wstring(PhaseNames[phase]) + L"->" + PhaseNames[phase + 1];
            if (handlePhases[phase].InputPresent || handlePhases[phase + 1].InputPresent)
            {
                const auto unavailable = !handlePhases[phase].Comparable || !handlePhases[phase + 1].Comparable;
                if (unavailable)
                {
                    const auto reason = !handlePhases[phase].InputPresent || !handlePhases[phase + 1].InputPresent
                                            ? L"NoHandleInput"
                                            : handlePhases[phase].Reason == L"LiveHandlesUnavailable" ||
                                                      handlePhases[phase + 1].Reason == L"LiveHandlesUnavailable"
                                                  ? L"LiveHandlesUnavailable"
                                                  : L"HandleComparisonUnavailable";
                    EmitGap(ctx, spec.Role, reason, transition);
                }
                for (const auto &change : sessions::CompareHandleMasks(handlePhases[phase], handlePhases[phase + 1]))
                {
                    auto row = knjson::Value::MakeObject();
                    row.Set(L"kind", knjson::Value(L"SessionHandleChange"));
                    row.Set(L"role", knjson::Value(spec.Role));
                    row.Set(L"transition", knjson::Value(transition));
                    row.Set(L"ownerPid", knjson::Value(change.OwnerPid));
                    row.Set(L"ownerCreateTime", knjson::Value(change.OwnerCreateTime));
                    row.Set(L"grantedAccess", knjson::Value(kncore::Hex(change.GrantedAccess)));
                    row.Set(L"direction", knjson::Value(change.Direction));
                    row.Set(L"targetPid", knjson::Value(spec.TargetPid));
                    row.Set(L"targetCreateTime", knjson::Value(spec.TargetCreateTime));
                    row.Set(L"observedMemoryRead", knjson::Value(false));
                    row.Set(L"interpretation",
                        knjson::Value(L"An observed access mask is a permission. It does not show that the target memory was read"));
                    result.Rows.Push(row);
                }
            }
            if (!spec.SnapshotsUsable)
            {
                continue;
            }
            if (spec.Phases[phase].Snapshots.empty() || spec.Phases[phase + 1].Snapshots.empty())
            {
                // One declared phase without a snapshot is a missing observation, not an unchanged one.
                if (!spec.Phases[phase].Snapshots.empty() || !spec.Phases[phase + 1].Snapshots.empty())
                {
                    EmitGap(ctx, spec.Role, L"SnapshotPhaseMissing", transition);
                }
                continue;
            }
            const auto diff = kncore::DiffSnapshots(spec.Phases[phase].Snapshots.front(), spec.Phases[phase + 1].Snapshots.front());
            if (diff.State == kncore::Status::InvalidInput || diff.State == kncore::Status::StaleContext ||
                diff.State == kncore::Status::Unavailable)
            {
                EmitGap(ctx, spec.Role, L"SnapshotComparisonRefused", transition);
                continue;
            }
            if (!diff.Collected.Complete)
            {
                EmitGap(ctx, spec.Role, L"SnapshotInputIncomplete", transition);
            }
            size_t emitted = 0;
            for (const auto &row : diff.Rows.Items())
            {
                const auto state = row.Get(L"state").AsString(L"");
                if (state == L"Unchanged")
                {
                    continue;
                }
                if (++emitted > 4096)
                {
                    EmitGap(ctx, spec.Role, L"ChangeRowBudgetReached", transition);
                    break;
                }
                auto change = knjson::Value::MakeObject();
                change.Set(L"kind", knjson::Value(L"SessionDriverChange"));
                change.Set(L"role", knjson::Value(spec.Role));
                change.Set(L"transition", knjson::Value(transition));
                change.Set(L"collector", row.Get(L"collector"));
                change.Set(L"key", row.Get(L"key"));
                change.Set(L"state", row.Get(L"state"));
                change.Set(L"unknownFields", row.Get(L"unknownFields"));
                change.Set(L"before", row.Get(L"before"));
                change.Set(L"after", row.Get(L"after"));
                change.Set(L"repeatInControl", knjson::Value(controlChanges.contains(
                    {row.Get(L"collector").AsString(L""), row.Get(L"key").AsString(L""), state})));
                change.Set(L"missingRowsAreNotRemovals", knjson::Value(true));
                result.Rows.Push(change);
            }
        }
    }

    auto verdict = knjson::Value::MakeObject();
    verdict.Set(L"kind", knjson::Value(L"SessionVerdict"));
    verdict.Set(L"verdict", knjson::Value(comparable ? L"BaselineComparisonAvailable" : L"BaselineComparisonWithheld"));
    verdict.Set(L"subjectRole", knjson::Value(investigation.Role));
    verdict.Set(L"normalBaselineComparable", knjson::Value(comparable));
    verdict.Set(L"observedMemoryRead", knjson::Value(false));
    verdict.Set(L"cheatVerdict", knjson::Value(false));
    verdict.Set(L"interpretation",
        knjson::Value(L"Version differences, repeated control observations and missing data are reported; no cheat or memory-access "
                      L"conclusion is produced"));
    result.Rows.Push(verdict);

    result.Collected.Complete = comparable && result.Collected.Unknown == 0 && result.State == kncore::Status::Success;
    if (!result.Collected.Complete && result.State == kncore::Status::Success)
    {
        result.State = kncore::Status::Partial;
        result.Collected.StopReason = comparable ? L"UnknownOrIncompleteInput" : L"VersionCombinationNotComparable";
    }
    for (size_t i = 0; i < std::min<size_t>(result.Rows.Items().size(), 96); ++i)
    {
        ctx.Out.AddLine(result.Rows.Items()[i].Write());
    }
    ctx.Out.AddLine(L"[driver-sessions] baseline=" + std::wstring(comparable ? L"available" : L"withheld") + L" rows=" +
                    std::to_wstring(result.Rows.Items().size()));
}
} // namespace kncmd
