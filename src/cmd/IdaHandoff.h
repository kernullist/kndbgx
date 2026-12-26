#pragma once

// Builds the IDA handoff bundle. A module-relative address is only exported when
// the capture, the module instance and the loaded file bytes are all identified, so a
// same-named file can never be attached to a capture address by name alone.

#include "CommandSpec.h"
#include <algorithm>
#include <vector>

namespace kncmd::handoff
{
struct ReadRange
{
    uint64_t Start = 0;
    uint64_t Size = 0;
};

// Transfer quantities are 0x-prefixed lowercase hexadecimal strings with at most 16
// digits. A JSON number is never accepted for an address or a size.
inline bool ParseHexQuantity(const std::wstring &text, uint64_t *value)
{
    if (text.size() < 3 || text.size() > 18 || !text.starts_with(L"0x"))
    {
        return false;
    }
    for (size_t i = 2; i < text.size(); ++i)
    {
        const auto character = text[i];
        if (!((character >= L'0' && character <= L'9') || (character >= L'a' && character <= L'f')))
        {
            return false;
        }
    }
    return kncore::ParseUnsigned(text, 16, value);
}

inline std::wstring FormatHexQuantity(uint64_t value)
{
    wchar_t buffer[32] = {};
    swprintf_s(buffer, L"0x%llx", static_cast<unsigned long long>(value));
    return buffer;
}

inline bool IsDigest(const std::wstring &text)
{
    if (text.size() != 64)
    {
        return false;
    }
    return std::all_of(text.begin(), text.end(),
                       [](wchar_t character)
                       {
                           return (character >= L'0' && character <= L'9') || (character >= L'a' && character <= L'f');
                       });
}

// A range with size 0, a wrapped last byte or an overlap is refused.
inline bool ValidateReadRanges(const std::vector<ReadRange> &ranges, std::wstring *reason)
{
    auto sorted = ranges;
    std::sort(sorted.begin(), sorted.end(),
               [](const ReadRange &left, const ReadRange &right)
               {
                   return left.Start < right.Start;
               });
    for (size_t i = 0; i < sorted.size(); ++i)
    {
        if (sorted[i].Size == 0)
        {
            *reason = L"ZeroSizedRange";
            return false;
        }
        if (sorted[i].Start > UINT64_MAX - (sorted[i].Size - 1))
        {
            *reason = L"RangeLastByteOverflow";
            return false;
        }
        if (i + 1 < sorted.size() && sorted[i + 1].Start - sorted[i].Start < sorted[i].Size)
        {
            *reason = L"OverlappingRanges";
            return false;
        }
    }
    return true;
}

// Appends the runs one retained memory row actually read. A byte the capture did not read
// is a null entry, and a null entry is never part of an acquired range, so a partly
// readable 16-byte row becomes the runs that were actually read. Only virtual reads share
// the address space of an exported capture address.
inline void AppendAcquiredRuns(const knjson::Value &row, std::vector<ReadRange> *runs)
{
    const auto &bytes = row.Get(L"bytes");
    if (row.Get(L"kind").AsString(L"") != L"MemoryBytes" || !bytes.IsArray() || bytes.Items().empty() || bytes.Items().size() > 64 ||
        (!row.Get(L"addressSpace").IsNull() && row.Get(L"addressSpace").AsString(L"") != L"virtual"))
    {
        return;
    }
    uint64_t address = 0;
    if (!ParseHexQuantity(row.Get(L"address").AsString(L""), &address) || address == 0 ||
        address > UINT64_MAX - (bytes.Items().size() - 1))
    {
        return;
    }
    const auto &items = bytes.Items();
    uint64_t start = 0;
    uint64_t size = 0;
    for (size_t index = 0; index < items.size(); ++index)
    {
        const auto byte = items[index].AsDouble(-1);
        if (!(byte >= 0 && byte <= 255) || byte != static_cast<unsigned>(byte))
        {
            if (size != 0)
            {
                runs->push_back({start, size});
                size = 0;
            }
            continue;
        }
        if (size == 0)
        {
            start = address + index;
        }
        ++size;
    }
    if (size != 0)
    {
        runs->push_back({start, size});
    }
}

// Sorted order makes the contiguous test a subtraction without wrapping, and a repeated
// or overlapping read extends the same run instead of invalidating the set.
inline std::vector<ReadRange> MergeAcquiredRuns(std::vector<ReadRange> runs)
{
    std::sort(runs.begin(), runs.end(),
              [](const ReadRange &left, const ReadRange &right)
              {
                  return left.Start < right.Start;
              });
    std::vector<ReadRange> merged;
    for (const auto &range : runs)
    {
        if (!merged.empty() && range.Start - merged.back().Start <= merged.back().Size)
        {
            const auto extent = (range.Start - merged.back().Start) + range.Size;
            merged.back().Size = std::max(merged.back().Size, extent);
            continue;
        }
        merged.push_back(range);
    }
    return merged;
}

// Builds the acquired byte ranges of one capture from every retained memory row set that
// shares it. A mapper candidate row carries no bytes of its own, so the capture's reads are
// the only evidence of which ranges around the candidate were actually acquired.
inline std::vector<ReadRange> AcquiredRangesOf(const std::vector<const knjson::Value *> &rowSets, bool *truncated = nullptr)
{
    std::vector<ReadRange> runs;
    for (const auto *rows : rowSets)
    {
        if (rows == nullptr)
        {
            continue;
        }
        for (const auto &row : rows->Items())
        {
            AppendAcquiredRuns(row, &runs);
        }
    }
    auto merged = MergeAcquiredRuns(std::move(runs));
    constexpr size_t limit = 64;
    if (truncated != nullptr)
    {
        *truncated = merged.size() > limit;
    }
    if (merged.size() > limit)
    {
        merged.resize(limit);
    }
    return merged;
}

// One row set is the single-result case.
inline std::vector<ReadRange> AcquiredRangesOf(const knjson::Value &rows)
{
    return AcquiredRangesOf(std::vector<const knjson::Value *>{&rows});
}

struct ModuleRange
{
    uint64_t Base = 0;
    uint64_t Size = 0;
    std::wstring Identity;
    std::wstring Name;
    std::wstring Timestamp;
    bool operator==(const ModuleRange &) const = default;
};

// The candidate address must belong to exactly one module range of the capture.
inline bool UniqueModuleRange(const std::vector<ModuleRange> &ranges, uint64_t address, ModuleRange *match, std::wstring *reason)
{
    size_t found = 0;
    for (const auto &range : ranges)
    {
        if (range.Size == 0 || range.Base > UINT64_MAX - (range.Size - 1))
        {
            continue;
        }
        if (address >= range.Base && address - range.Base < range.Size)
        {
            if (found != 0 && range == *match)
            {
                continue;
            }
            *match = range;
            ++found;
        }
    }
    if (found == 0)
    {
        *reason = L"AddressOutsideSingleModule";
        return false;
    }
    if (found > 1)
    {
        *reason = L"ModuleOwnershipAmbiguous";
        return false;
    }
    return true;
}

struct Binding
{
    bool Valid = false;
    std::wstring CaptureId;
    std::wstring CaptureSha256;
    uint64_t ModuleBase = 0;
    uint64_t ImageSize = 0;
    std::wstring LoadedFileSha256;
    std::wstring Reason;
};

// One binding identifies the capture, the module instance and the loaded original
// file bytes together. A partial binding cannot place an address in a file.
inline bool ParseBindings(const knjson::Value &document, std::vector<Binding> *bindings, std::wstring *reason)
{
    if (document.Get(L"schema").AsString(L"") != L"kndbgx.load-bindings.v1")
    {
        *reason = L"UnknownSchema";
        return false;
    }
    const auto &items = document.Get(L"bindings");
    if (!items.IsArray() || items.Items().empty() || items.Items().size() > 256)
    {
        *reason = L"BindingListMissing";
        return false;
    }
    for (const auto &entry : items.Items())
    {
        Binding binding;
        binding.CaptureId = entry.Get(L"captureId").AsString(L"");
        binding.CaptureSha256 = entry.Get(L"captureSha256").AsString(L"");
        binding.LoadedFileSha256 = entry.Get(L"loadedFileSha256").AsString(L"");
        if (binding.CaptureId.empty() || binding.CaptureId.size() > 256 || !IsDigest(binding.CaptureSha256) ||
            !IsDigest(binding.LoadedFileSha256) || !ParseHexQuantity(entry.Get(L"moduleBase").AsString(L""), &binding.ModuleBase) ||
            !ParseHexQuantity(entry.Get(L"imageSize").AsString(L""), &binding.ImageSize) || binding.ImageSize == 0 ||
            binding.ModuleBase > UINT64_MAX - (binding.ImageSize - 1))
        {
            binding.Reason = L"InvalidBindingRecord";
            bindings->push_back(std::move(binding));
            continue;
        }
        binding.Valid = true;
        binding.Reason = L"CaptureAndModuleInstanceIdentified";
        bindings->push_back(std::move(binding));
    }
    return true;
}

struct HandoffPlan
{
    bool FileBound = false;
    uint64_t Rva = 0;
    size_t BindingIndex = 0;
    std::wstring Reason;
};

// The exported file identity requires one binding that names the same capture digest,
// the same module instance and the separately hashed module file.
inline HandoffPlan PlanHandoff(uint64_t address, const ModuleRange &module, const std::vector<Binding> &bindings,
                              const std::wstring &captureSha256, const std::wstring &moduleFileSha256)
{
    HandoffPlan plan;
    if (address < module.Base || address - module.Base >= module.Size || module.Base > UINT64_MAX - (module.Size - 1))
    {
        plan.Reason = L"AddressOutsideSingleModule";
        return plan;
    }
    if (!IsDigest(captureSha256))
    {
        plan.Reason = L"CaptureDigestUnavailable";
        return plan;
    }
    if (!IsDigest(moduleFileSha256))
    {
        plan.Reason = L"ModuleFileDigestUnavailable";
        return plan;
    }
    size_t matched = 0;
    for (size_t index = 0; index < bindings.size(); ++index)
    {
        const auto &binding = bindings[index];
        if (!binding.Valid || binding.CaptureSha256 != captureSha256 || binding.ModuleBase != module.Base)
        {
            continue;
        }
        plan.BindingIndex = index;
        ++matched;
    }
    if (matched > 1)
    {
        plan.Reason = L"ConflictingBindings";
        return plan;
    }
    if (matched == 0 || bindings[plan.BindingIndex].ImageSize != module.Size ||
        bindings[plan.BindingIndex].LoadedFileSha256 != moduleFileSha256)
    {
        plan.Reason = L"NoBindingForCaptureAndModuleInstance";
        return plan;
    }
    plan.FileBound = true;
    plan.Rva = address - module.Base;
    plan.Reason = L"CaptureModuleInstanceAndFileIdentified";
    return plan;
}
} // namespace kncmd::handoff
