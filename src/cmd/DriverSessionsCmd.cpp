#include "SessionCompare.h"
#include "../core/ResultStore.h"
#include "../util/SnapshotStore.h"
#include <map>

namespace kncmd
{
namespace
{
using sessions::HandleObservation;
using sessions::HandlePhase;

constexpr size_t PhaseCount = 3;
constexpr const wchar_t *PhaseNames[PhaseCount] = {L"before", L"during", L"after"};

struct PhaseInputs
{
    std::optional<kncore::Snapshot> Capture;
    size_t DeclaredSnapshots = 0;
    bool MissingResult = false;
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
HandlePhase BuildHandlePhase(const PhaseInputs &inputs, bool stable, const std::wstring &targetPid, const std::wstring &targetCreateTime)
{
    HandlePhase phase;
    phase.InputPresent = inputs.MissingResult || !inputs.Results.empty();
    if (!phase.InputPresent)
    {
        phase.Reason = L"NoHandleInput";
        return phase;
    }
    if (inputs.MissingResult)
    {
        phase.Reason = L"SourceNotRetained";
    }
    const auto *snapshot = stable && inputs.Capture ? &*inputs.Capture : nullptr;
    const knjson::Value *processes = nullptr;
    std::map<std::wstring, std::wstring> owners;
    if (snapshot != nullptr && snapshot->Metadata.Get(L"targetStable").AsBool(false))
    {
        const auto found = snapshot->Collections.find(L"processes");
        if (found != snapshot->Collections.end() && found->second.Get(L"status").AsString(L"") == L"Success" &&
            found->second.Get(L"coverage").Get(L"complete").AsBool(false) &&
            found->second.Get(L"coverage").Get(L"unknownEntries").AsString(L"") == L"0" &&
            found->second.Get(L"coverage").Get(L"unreadableEntries").AsString(L"") == L"0")
        {
            processes = &found->second;
            owners = sessions::ProcessInstances(processes->Get(L"rows"));
        }
    }
    for (size_t index = 0; index < inputs.Results.size(); ++index)
    {
        const auto &stored = inputs.Results[index];
        const auto &data = stored->Data;
        std::wstring failure;
        if (data.CommandId != L"!handles")
        {
            failure = L"NotAHandleResult:" + data.CommandId;
        }
        else if (data.State == kncore::Status::Unavailable || data.State == kncore::Status::Unsupported)
        {
            failure = L"LiveHandlesUnavailable";
        }
        else if (data.State != kncore::Status::Success || !data.Collected.Complete || data.Collected.Unknown || data.Collected.Unreadable)
        {
            failure = L"HandleInputIncomplete";
        }
        else if (processes == nullptr)
        {
            failure = L"MissingProcessInventory";
        }
        else
        {
            const auto sameStop = [&](const knjson::Value &target)
            {
                return !data.Stamp.SessionId.empty() && data.Stamp.SessionId == target.Get(L"sessionId").AsString(L"") &&
                       std::to_wstring(data.Stamp.TargetGeneration) == target.Get(L"targetGeneration").AsString(L"") &&
                       std::to_wstring(data.Stamp.StopEpoch) == target.Get(L"stopEpoch").AsString(L"");
            };
            const auto &scope = data.Analysis.Get(L"handleScope");
            if (!sameStop(snapshot->Metadata.Get(L"target")) || !sameStop(processes->Get(L"target")))
            {
                failure = L"HandleStopMismatch";
            }
            else if (!scope.IsObject() || scope.Get(L"targetPid").AsString(targetPid) != targetPid)
            {
                failure = L"HandleScopeMismatch";
            }
            else
            {
                phase.OwnerScopes.insert(scope.Get(L"ownerPid").AsString(L"*"));
            }
        }
        if (!failure.empty())
        {
            phase.Reason = failure;
            phase.Excluded.push_back({inputs.ResultIds[index], 0, failure});
            continue;
        }
        const auto &rows = stored->Data.Rows.Items();
        for (size_t rowIndex = 0; rowIndex < rows.size(); ++rowIndex)
        {
            const auto &row = rows[rowIndex];
            const auto pid = row.Get(L"targetPid").AsString(L"");
            if (row.Get(L"kind").AsString(L"") == L"ProcessHandle" && !pid.empty() && pid != targetPid)
            {
                // Unfiltered results can contain handles to unrelated processes.
                continue;
            }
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
            const auto owner = owners.find(observation.OwnerPid);
            if (observation.OwnerPid.empty() || owner == owners.end() || owner->second.empty())
            {
                phase.Excluded.push_back({inputs.ResultIds[index], rowIndex, L"OwnerInstanceUnresolved"});
                continue;
            }
            observation.OwnerCreateTime = owner->second;
            phase.Observations.push_back(std::move(observation));
        }
    }
    phase.Comparable = phase.Reason.empty() && phase.Excluded.empty();
    return phase;
}

// Never compare target-local keys, missing identities or unrelated transitions across sessions.
std::wstring RepeatKey(const knjson::Value &row)
{
    if (!row.Get(L"knownChanged").AsBool(false) || row.Get(L"unknownFields").AsBool(true))
    {
        return {};
    }
    auto key = knjson::Value::MakeArray();
    key.Push(row.Get(L"collector"));
    key.Push(row.Get(L"state"));
    for (const auto *side : {L"before", L"after"})
    {
        const auto &observation = row.Get(side);
        if (observation.IsNull())
        {
            key.Push(knjson::Value());
            continue;
        }
        const auto identity = kncore::SnapshotKey(observation, true);
        if (identity.empty())
        {
            return {};
        }
        auto normalized = kncore::ComparableRow(observation, true);
        bool unknown = false;
        kncore::SameKnownValue(normalized, normalized, unknown);
        if (unknown)
        {
            return {};
        }
        key.Push(knjson::Value(identity));
        key.Push(normalized);
    }
    return key.Write();
}

bool SharesCapture(const SessionSpec &subject, const SessionSpec &control)
{
    for (const auto &left : subject.Phases)
    {
        if (!left.Capture)
        {
            continue;
        }
        const auto &a = left.Capture->Metadata.Get(L"target");
        for (const auto &right : control.Phases)
        {
            if (!right.Capture)
            {
                continue;
            }
            const auto &b = right.Capture->Metadata.Get(L"target");
            if (a.Get(L"sessionId").AsString(L"") == b.Get(L"sessionId").AsString(L"") &&
                a.Get(L"targetGeneration").AsString(L"") == b.Get(L"targetGeneration").AsString(L"") &&
                a.Get(L"stopEpoch").AsString(L"") == b.Get(L"stopEpoch").AsString(L""))
            {
                return true;
            }
        }
    }
    return false;
}

// A positive repeat needs a matching observation. A negative needs coverage in every control.
struct ControlTransition
{
    std::set<std::wstring> Changes;
    std::map<std::wstring, size_t> CompleteControls;

    void Record(const kncore::Result &diff)
    {
        std::set<std::wstring> complete;
        for (const auto &input : diff.Analysis.Get(L"inputCollections").Items())
        {
            if (input.Get(L"coverageComplete").AsBool(false) && input.Get(L"identitiesKnown").AsBool(false))
            {
                complete.insert(input.Get(L"collector").AsString(L""));
            }
        }
        for (const auto &row : diff.Rows.Items())
        {
            if (row.Get(L"state").AsString(L"") == L"Unchanged")
            {
                continue;
            }
            auto key = RepeatKey(row);
            if (key.empty())
            {
                complete.erase(row.Get(L"collector").AsString(L""));
            }
            else
            {
                Changes.insert(std::move(key));
            }
        }
        for (const auto &name : complete)
        {
            ++CompleteControls[name];
        }
    }

    knjson::Value Repeat(const knjson::Value &row, size_t controls) const
    {
        const auto key = RepeatKey(row);
        if (key.empty())
        {
            return {};
        }
        if (Changes.contains(key))
        {
            return knjson::Value(true);
        }
        const auto found = CompleteControls.find(row.Get(L"collector").AsString(L""));
        return found != CompleteControls.end() && found->second == controls ? knjson::Value(false) : knjson::Value();
    }
};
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
                    if (++spec.Phases[phase].DeclaredSnapshots != 1)
                    {
                        continue;
                    }
                    kncore::Snapshot snapshot;
                    if (knutil::LoadSnapshot(text.substr(9), snapshot).State != kncore::Status::Success)
                    {
                        EmitGap(ctx, spec.Role, L"InvalidSnapshot", text);
                        continue;
                    }
                    spec.Phases[phase].Capture = std::move(snapshot);
                }
                else
                {
                    auto stored = kncore::Results().Find(text);
                    if (!stored)
                    {
                        spec.Phases[phase].MissingResult = true;
                        EmitGap(ctx, spec.Role, L"SourceNotRetained", text);
                        continue;
                    }
                    spec.Phases[phase].Results.push_back(std::move(stored));
                    spec.Phases[phase].ResultIds.push_back(text);
                }
            }
        }
        // Every phase of one session must describe the same target generation.
        std::set<std::pair<std::wstring, std::wstring>> identities;
        bool stable = true;
        for (size_t phase = 0; phase < PhaseCount; ++phase)
        {
            if (spec.Phases[phase].Capture)
            {
                const auto &snapshot = *spec.Phases[phase].Capture;
                identities.emplace(snapshot.Metadata.Get(L"target").Get(L"sessionId").AsString(L""),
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

    const auto subject = std::find_if(specs.begin(), specs.end(), [](const SessionSpec &spec)
    {
        return spec.Role == L"investigation";
    });
    if (subject == specs.end())
    {
        ctx.Out.Fail(kncore::Status::InvalidInput,
                     L"Declare exactly one session with role \"investigation\"; the other sessions are control sessions");
        return;
    }
    std::rotate(specs.begin(), subject, subject + 1);
    const auto &investigation = specs.front();
    bool versionsMatch = specs.size() >= 2;
    bool hasInputs = true;
    for (const auto &spec : specs)
    {
        versionsMatch = versionsMatch && sessions::BaselineComparable(investigation.WindowsBuild, investigation.GameVersion,
                                                                      investigation.AntiCheatVersion, spec.WindowsBuild,
                                                                      spec.GameVersion, spec.AntiCheatVersion);
        hasInputs = hasInputs && spec.SnapshotsUsable;
        if (&spec != &investigation && SharesCapture(investigation, spec))
        {
            hasInputs = false;
            EmitGap(ctx, spec.Role, L"SharedControlCapture");
        }
        for (const auto &phase : spec.Phases)
        {
            hasInputs = hasInputs && phase.Capture.has_value();
        }
    }
    const bool comparable = versionsMatch && hasInputs;
    ControlTransition controls[PhaseCount - 1];
    for (size_t index = 1; comparable && index < specs.size(); ++index)
    {
        const auto &control = specs[index];
        for (size_t phase = 0; phase + 1 < PhaseCount; ++phase)
        {
            const auto diff = kncore::DiffSnapshots(*control.Phases[phase].Capture, *control.Phases[phase + 1].Capture);
            controls[phase].Record(diff);
        }
    }
    for (const auto &spec : specs)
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
        if (!versionsMatch)
        {
            EmitGap(ctx, spec.Role, specs.size() < 2 ? L"NoControlSession" : L"VersionCombinationNotComparable",
                    specs.size() < 2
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
            if (spec.Phases[phase].DeclaredSnapshots > 1)
            {
                auto row = knjson::Value::MakeObject();
                row.Set(L"kind", knjson::Value(L"SessionComparisonLimitation"));
                row.Set(L"role", knjson::Value(spec.Role));
                row.Set(L"phase", knjson::Value(PhaseNames[phase]));
                row.Set(L"reason", knjson::Value(L"ExtraSnapshotsNotCompared"));
                row.Set(L"declaredSnapshots", knjson::Value(static_cast<double>(spec.Phases[phase].DeclaredSnapshots)));
                row.Set(L"detail", knjson::Value(L"Only the first snapshot declared for this phase is compared"));
                result.Rows.Push(row);
                result.Limitations.Push(row);
            }
        }

        std::vector<HandlePhase> handlePhases;
        for (size_t phase = 0; phase < PhaseCount; ++phase)
        {
            handlePhases.push_back(BuildHandlePhase(spec.Phases[phase], spec.SnapshotsUsable,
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
                const auto &left = handlePhases[phase];
                const auto &right = handlePhases[phase + 1];
                const auto unavailable = !left.Comparable || !right.Comparable || left.OwnerScopes != right.OwnerScopes;
                if (unavailable)
                {
                    const auto reason = !left.Reason.empty() ? left.Reason : !right.Reason.empty() ? right.Reason :
                                        left.OwnerScopes != right.OwnerScopes ? L"HandleScopeMismatch" : L"HandleComparisonUnavailable";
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
            if (!spec.Phases[phase].Capture || !spec.Phases[phase + 1].Capture)
            {
                EmitGap(ctx, spec.Role, L"SnapshotPhaseMissing", transition);
                continue;
            }
            const auto diff = kncore::DiffSnapshots(*spec.Phases[phase].Capture, *spec.Phases[phase + 1].Capture);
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
                change.Set(L"repeatInControl", comparable && &spec == &investigation
                                                   ? controls[phase].Repeat(row, specs.size() - 1)
                                                   : knjson::Value());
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
        result.Collected.StopReason = versionsMatch ? L"UnknownOrIncompleteInput" : L"VersionCombinationNotComparable";
    }
    for (size_t i = 0; i < std::min<size_t>(result.Rows.Items().size(), 96); ++i)
    {
        ctx.Out.AddLine(result.Rows.Items()[i].Write());
    }
    ctx.Out.AddLine(L"[driver-sessions] baseline=" + std::wstring(comparable ? L"available" : L"withheld") + L" rows=" +
                    std::to_wstring(result.Rows.Items().size()));
}
} // namespace kncmd
