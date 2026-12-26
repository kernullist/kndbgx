#pragma once

#include "PageWalk.h"
#include "../core/PageTableReader.h"
#include <functional>

namespace knengine
{
// One collection on one observed stop. Physical table pages are shared across
// processes, while every translation starts from that process's verified DTB.
class BfeTranslation
{
  public:
    using Translate = std::function<std::optional<uint64_t>(uint64_t)>;
    BfeTranslation(kncore::TargetReader &reader, const kncore::TargetArchitecture &architecture,
                   kncore::WalkBudget &budget, bool frozen, std::function<bool()> current, Translate native)
        : tables_(reader, budget, frozen, 64), architecture_(architecture), budget_(budget), frozen_(frozen),
          current_(std::move(current)), native_(std::move(native))
    {
    }

    std::optional<uint64_t> Address(uint64_t address, uint64_t dtb)
    {
        if (!Check())
        {
            return {};
        }
        PageWalkResult walk;
        if (frozen_ && dtb != 0 && WalkPageTables(tables_, architecture_, address, dtb, &walk))
        {
            if (!Check())
            {
                return {};
            }
            ++Direct;
            return walk.PhysicalAddress;
        }
        if (!Check())
        {
            return {};
        }
        // The engine retains Windows transition/prototype-PTE handling and
        // supports sparse dumps whose page table bytes are unavailable.
        ++Native;
        const auto result = native_(address);
        return Check() ? result : std::nullopt;
    }

    void Report(knjson::Value &analysis) const
    {
        analysis.Set(L"bfeLoaderDirectTranslations", knjson::Value(std::to_wstring(Direct)));
        analysis.Set(L"bfeLoaderEngineTranslations", knjson::Value(std::to_wstring(Native)));
        analysis.Set(L"bfeLoaderTableBlocks", knjson::Value(std::to_wstring(tables_.Pages)));
        analysis.Set(L"bfeLoaderTableBlockBytes", knjson::Value(L"64"));
        analysis.Set(L"bfeLoaderTableHits", knjson::Value(std::to_wstring(tables_.Hits)));
        analysis.Set(L"bfeLoaderTableFallbacks", knjson::Value(std::to_wstring(tables_.Fallbacks)));
    }

    uint64_t Direct = 0;
    uint64_t Native = 0;

  private:
    bool Check()
    {
        if (!budget_.CanRead())
        {
            return false;
        }
        if (frozen_ && !current_())
        {
            return budget_.Stop(kncore::Status::StaleContext, L"BfeTranslationContextChanged");
        }
        return true;
    }

    kncore::PageTableReader tables_;
    const kncore::TargetArchitecture &architecture_;
    kncore::WalkBudget &budget_;
    bool frozen_;
    std::function<bool()> current_;
    Translate native_;
};
} // namespace knengine
