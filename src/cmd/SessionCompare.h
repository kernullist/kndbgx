#pragma once

// Compares the before/during/after phases of one investigation session with a
// control session. A granted access mask is a permission, not an observed memory
// read, and a reused PID is not the same process instance.

#include "CommandSpec.h"
#include <map>
#include <set>
#include <vector>

namespace kncmd::sessions
{
struct HandleObservation
{
    std::wstring ResultId;
    size_t RowIndex = 0;
    std::wstring OwnerPid;
    std::wstring OwnerCreateTime;
    uint32_t GrantedAccess = 0;
};

struct ExcludedRow
{
    std::wstring ResultId;
    size_t RowIndex = 0;
    std::wstring Reason;
};

struct HandlePhase
{
    bool InputPresent = false;
    bool Comparable = false;
    std::wstring Reason;
    std::vector<HandleObservation> Observations;
    std::vector<ExcludedRow> Excluded;
};

inline bool ParseAccessMask(const std::wstring &text, uint32_t *value)
{
    uint64_t wide = 0;
    if (text.size() < 3 || text.size() > 10 || !(text.starts_with(L"0x") || text.starts_with(L"0X")) ||
        !kncore::ParseUnsigned(text, 16, &wide) || wide > 0xffffffffull)
    {
        return false;
    }
    *value = static_cast<uint32_t>(wide);
    return true;
}

// A handle row supports a permission comparison only when it names the target
// instance the session declared and carries a 32-bit access mask.
inline bool HandleRowUsable(const knjson::Value &row, const std::wstring &targetPid, const std::wstring &targetCreateTime,
                            uint32_t *mask, std::wstring *reason)
{
    if (!row.IsObject() || row.Get(L"kind").AsString(L"") != L"ProcessHandle")
    {
        *reason = L"NotAProcessHandleRow";
        return false;
    }
    const auto pid = row.Get(L"targetPid").AsString(L"");
    const auto created = row.Get(L"targetCreateTime").AsString(L"");
    if (pid.empty() || created.empty() || pid != targetPid || created != targetCreateTime)
    {
        *reason = L"TargetInstanceNotConfirmed";
        return false;
    }
    if (!ParseAccessMask(row.Get(L"grantedAccess").AsString(L""), mask))
    {
        *reason = L"AccessMaskUnreadable";
        return false;
    }
    return true;
}

// The owner instance is only known when the same stop's process list names that
// PID with exactly one creation time.
inline bool ResolveOwner(const std::vector<knjson::Value> &processRows, const std::wstring &ownerPid, std::wstring *createTime)
{
    std::set<std::wstring> times;
    for (const auto &row : processRows)
    {
        if (row.Get(L"kind").AsString(L"") != L"Process" || row.Get(L"pid").AsString(L"") != ownerPid)
        {
            continue;
        }
        const auto created = row.Get(L"createTime").AsString(L"");
        if (!created.empty())
        {
            times.insert(created);
        }
    }
    if (times.size() != 1)
    {
        return false;
    }
    *createTime = *times.begin();
    return true;
}

struct HandleChange
{
    std::wstring OwnerPid;
    std::wstring OwnerCreateTime;
    uint32_t GrantedAccess = 0;
    std::wstring Direction;
};

// Compares the observed mask sets per resolved owner and target instance pair.
// An individual handle's access is never reported as having changed.
inline std::vector<HandleChange> CompareHandleMasks(const HandlePhase &before, const HandlePhase &after)
{
    std::vector<HandleChange> changes;
    if (!before.Comparable || !after.Comparable)
    {
        return changes;
    }
    const auto key = [](const HandleObservation &observation)
    {
        return std::make_pair(observation.OwnerPid, observation.OwnerCreateTime);
    };
    std::map<std::pair<std::wstring, std::wstring>, std::set<uint32_t>> first, second;
    for (const auto &observation : before.Observations)
    {
        first[key(observation)].insert(observation.GrantedAccess);
    }
    for (const auto &observation : after.Observations)
    {
        second[key(observation)].insert(observation.GrantedAccess);
    }
    std::set<std::pair<std::wstring, std::wstring>> owners;
    for (const auto &entry : first)
    {
        owners.insert(entry.first);
    }
    for (const auto &entry : second)
    {
        owners.insert(entry.first);
    }
    for (const auto &owner : owners)
    {
        const auto &oldMasks = first[owner];
        const auto &newMasks = second[owner];
        for (const auto mask : newMasks)
        {
            if (!oldMasks.contains(mask))
            {
                changes.push_back({owner.first, owner.second, mask, L"Added"});
            }
        }
        for (const auto mask : oldMasks)
        {
            if (!newMasks.contains(mask))
            {
                changes.push_back({owner.first, owner.second, mask, L"Removed"});
            }
        }
    }
    return changes;
}

// The normal baseline is comparable only when both sessions declare the same
// Windows build, game version and anti-cheat version.
inline bool BaselineComparable(const std::wstring &leftBuild, const std::wstring &leftGame, const std::wstring &leftAntiCheat,
                               const std::wstring &rightBuild, const std::wstring &rightGame, const std::wstring &rightAntiCheat)
{
    return !leftBuild.empty() && !leftGame.empty() && !leftAntiCheat.empty() && leftBuild == rightBuild && leftGame == rightGame &&
        leftAntiCheat == rightAntiCheat;
}
} // namespace kncmd::sessions
