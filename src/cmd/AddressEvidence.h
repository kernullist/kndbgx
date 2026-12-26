#pragma once

// Cross-references one mapper candidate row against the other observations of
// the same capture. A recorded routine value is an address reference, never a call
// history, and an ownership label derived from an incomplete module inventory is
// not independent evidence.

#include "CommandSpec.h"
#include "../core/ResultAddress.h"
#include "../core/ResultStore.h"
#include <set>
#include <vector>

namespace kncmd::evidence
{
struct CandidateRange
{
    bool Usable = false;
    bool SizeFromPeImage = false;
    uint64_t Base = 0;
    uint64_t Size = 0;
    std::wstring Reason;
};

// A quantity is an explicit 0x-prefixed hexadecimal string, as exported by the
// mapper row. Decimal is never accepted for an address.
inline bool ParseQuantity(const std::wstring &text, uint64_t *value)
{
    if (text.size() < 3 || text.size() > 18 || !(text.starts_with(L"0x") || text.starts_with(L"0X")))
    {
        return false;
    }
    return kncore::ParseUnsigned(text, 16, value);
}

inline bool ParseCount(const std::wstring &text, uint64_t *value)
{
    return !text.empty() && text.size() <= 20 && kncore::ParseUnsigned(text, 10, value);
}

inline CandidateRange CandidateFromRow(const knjson::Value &row)
{
    CandidateRange range;
    if (!row.IsObject() || row.Get(L"kind").AsString(L"") != L"MapperImage")
    {
        range.Reason = L"NotAMapperCandidateRow";
        return range;
    }
    if (!ParseQuantity(row.Get(L"baseAddress").AsString(L""), &range.Base) || range.Base == 0)
    {
        range.Reason = L"CandidateBaseUnavailable";
        return range;
    }
    uint64_t size = 0;
    if (ParseCount(row.Get(L"size").AsString(L""), &size) && size != 0)
    {
        range.Size = size;
    }
    else if (ParseCount(row.Get(L"imageSize").AsString(L""), &size) && size != 0)
    {
        // The PE-declared image size is not the observed mapping extent.
        range.Size = size;
        range.SizeFromPeImage = true;
    }
    else
    {
        range.Reason = L"CandidateRangeSizeUnknown";
        return range;
    }
    if (range.Base > UINT64_MAX - range.Size)
    {
        range.Reason = L"CandidateRangeOverflow";
        range.Size = 0;
        return range;
    }
    range.Usable = true;
    range.Reason = range.SizeFromPeImage ? L"ObservedBaseWithPeImageSize" : L"ObservedMappingRange";
    return range;
}

struct ReferenceHit
{
    std::wstring ResultId;
    size_t RowIndex = 0;
    std::wstring RowKind;
    std::wstring Family;
    std::wstring Field;
    uint64_t Address = 0;
    uint64_t Offset = 0;
    std::wstring Ownership;
    std::wstring Module;
    std::wstring ModuleIdentity;
    bool RoutineValue = false;
    bool Duplicate = false;
};

inline std::wstring JoinPath(const knjson::Value &path)
{
    std::wstring text;
    for (const auto &part : path.Items())
    {
        if (!text.empty())
        {
            text += L".";
        }
        text += part.AsString(L"");
    }
    return text;
}

// Only a field that carries a routine pointer read from the target is an address
// reference. Other virtual fields are structural records of the same capture.
inline bool RoutineValuedField(const std::wstring &field)
{
    return field == L"routine" || field == L"preRoutine" || field == L"postRoutine" || field == L"handler" ||
        field == L"classifyRoutine" || field == L"notifyRoutine" || field == L"flowDeleteRoutine" || field == L"driverInit" ||
        field == L"driverUnload" || field == L"driverStartIo" || field == L"DispatchRoutine" ||
        field == L"entryRoutine" || field == L"filterHandler";
}

inline bool UsableAddressSource(const kncore::Result &source)
{
    return (source.State == kncore::Status::Success || source.State == kncore::Status::Partial) &&
           source.CommandId != L"driver-address" && kncore::ResultHasTargetAddresses(source);
}

inline bool OwnershipDerived(const std::wstring &ownership)
{
    return ownership == L"IncompleteModuleInventory" || ownership == L"Unknown" ||
        ownership == L"NoCollectedImageContainsAddress" || ownership == L"OverlappingModuleRanges";
}

inline std::vector<ReferenceHit> ReferencesInRange(
    const std::vector<std::pair<std::wstring, std::shared_ptr<const kncore::StoredResult>>> &sources,
    const kncore::StoredResult &subject, const CandidateRange &range, const kncore::SessionStamp &capture)
{
    std::vector<ReferenceHit> hits;
    std::set<std::wstring> seen;
    for (const auto &source : sources)
    {
        if (source.second == nullptr || source.second->Id == subject.Id)
        {
            continue;
        }
        // Only the same capture can place an address in this range.
        if (source.second->Data.Stamp != capture || !UsableAddressSource(source.second->Data))
        {
            continue;
        }
        const auto &rows = source.second->Data.Rows.Items();
        for (size_t index = 0; index < rows.size(); ++index)
        {
            const auto &row = rows[index];
            const auto descriptors = kncore::ResultAddressFields(row, &source.second->Data);
            for (const auto &descriptor : descriptors.Items())
            {
                if (descriptor.Get(L"space").AsString(L"") != L"virtual")
                {
                    continue;
                }
                const auto path = descriptor.Get(L"path");
                const auto raw = kncore::AddressPathValue(row, path).AsString(L"");
                uint64_t address = 0;
                if (!ParseQuantity(raw, &address) || address < range.Base || address - range.Base >= range.Size)
                {
                    continue;
                }
                ReferenceHit hit;
                hit.ResultId = source.second->Id;
                hit.RowIndex = index;
                hit.RowKind = row.Get(L"kind").AsString(L"");
                hit.Family = row.Get(L"family").AsString(L"");
                hit.Field = JoinPath(path);
                hit.Address = address;
                hit.Offset = address - range.Base;
                hit.Ownership = row.Get(L"ownership").AsString(L"");
                hit.Module = row.Get(L"module").AsString(L"");
                hit.ModuleIdentity = row.Get(L"moduleIdentity").AsString(L"");
                hit.RoutineValue = RoutineValuedField(hit.Field);
                const auto key = hit.ResultId + L":" + hit.Field + L":" + kncore::Hex(address);
                hit.Duplicate = !seen.insert(key).second;
                hits.push_back(hit);
            }
        }
    }
    return hits;
}
} // namespace kncmd::evidence
