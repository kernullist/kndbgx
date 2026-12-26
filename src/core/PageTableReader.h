#pragma once

#include "CollectorRead.h"
#include <unordered_map>

namespace kncore
{
// One walk on a stopped target. Only complete physical table pages are reusable.
class PageTableReader final : public TargetReader
{
  public:
    PageTableReader(TargetReader &source, WalkBudget &budget, bool frozen, size_t blockBytes = 4096)
        : source_(source, budget), budget_(budget),
          frozen_(frozen && blockBytes >= 8 && blockBytes <= 4096 && (blockBytes & (blockBytes - 1)) == 0),
          blockBytes_(blockBytes)
    {
    }

    ReadResult Read(AddressSpace space, uint64_t address, size_t length) override
    {
        if (!frozen_ || space != AddressSpace::Physical || length != 8 || address % 8 != 0 || !budget_.CanRead())
        {
            return source_.Read(space, address, length);
        }
        const auto base = address & ~uint64_t(blockBytes_ - 1);
        auto it = pages_.find(base);
        if (it == pages_.end())
        {
            if (pages_.size() >= 4096)
            {
                ++Fallbacks;
                return source_.Read(space, address, length);
            }
            ++Pages;
            auto block = source_.Read(space, base, blockBytes_);
            if (!ExactBytes(block, blockBytes_))
            {
                // Sparse dump or short transfer. Never cache missing bytes or
                // retry after cancellation, a context switch or a fatal error.
                ++Fallbacks;
                return source_.Read(space, address, length);
            }
            it = pages_.emplace(base, std::move(block.Bytes)).first;
        }
        else
        {
            ++Hits;
        }
        ReadResult result;
        result.Space = space;
        result.Address = address;
        result.Requested = result.Transferred = length;
        result.State = Status::Success;
        const auto *slot = it->second.data() + (address - base);
        result.Bytes.assign(slot, slot + length);
        result.Valid.assign(length, 1);
        return result;
    }

    void Report(knjson::Value &analysis) const
    {
        analysis.Set(L"tablePageReads", knjson::Value(std::to_wstring(Pages)));
        analysis.Set(L"tableCacheHits", knjson::Value(std::to_wstring(Hits)));
        analysis.Set(L"tableSlotFallbacks", knjson::Value(std::to_wstring(Fallbacks)));
    }

    uint64_t Pages = 0;
    uint64_t Hits = 0;
    uint64_t Fallbacks = 0;

  private:
    CollectionReadGuard source_;
    WalkBudget &budget_;
    bool frozen_;
    size_t blockBytes_;
    std::unordered_map<uint64_t, std::vector<unsigned char>> pages_;
};
} // namespace kncore
