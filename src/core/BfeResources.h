#pragma once

#include "BfeRead.h"
#include "MappedResources.h"
#include "PolicyStore3501.h"

namespace kncore
{
// Restricted to VerifyBfeImage. Never provide table, heap or policy data
// from a backing file. Keep all readable bytes from the process authoritative.
class BfeIdentitySource final : public TargetReader
{
  public:
    using Open = std::function<ByteReader *()>;
    BfeIdentitySource(TargetReader &target, uint64_t base, Open open) : target_(target), base_(base), open_(std::move(open))
    {
    }
    size_t SectionReads = 0;
    std::optional<uint64_t> MissingRva;

    ReadResult Read(AddressSpace space, uint64_t address, size_t size) override
    {
        auto data = target_.Read(space, address, size);
        if (space != AddressSpace::Virtual || address < base_ || size == 0 || size > 4096)
        {
            return data;
        }
        const auto rva = address - base_;
        const bool header = rva == 0 && size == 4096;
        if (!ExactBytes(data, size))
        {
            MissingRva = rva;
            if (data.State != Status::Partial || data.Transferred != 0 || !open_)
            {
                return data;
            }
            const auto offset = header ? std::optional<uint64_t>(0) : PeFileOffset(image_, rva, size);
            if (!offset)
            {
                return data;
            }
            auto *file = open_();
            std::vector<unsigned char> loaded(size);
            if (!file || !file->Read(*offset, loaded))
            {
                return data;
            }
            data.Bytes = std::move(loaded);
            data.Valid.assign(size, 1);
            data.Transferred = size;
            data.State = Status::Success;
            data.Error = {};
            ++SectionReads;
            MissingRva.reset();
        }
        if (header)
        {
            PeImage parsed;
            if (ParsePeHeaders(data.Bytes, &parsed))
            {
                image_ = std::move(parsed);
            }
        }
        return data;
    }

  private:
    TargetReader &target_;
    uint64_t base_;
    Open open_;
    PeImage image_{};
};

inline bool RetiredServiceHost(uint64_t created, std::optional<uint64_t> exited, std::optional<uint64_t> threads,
                               std::optional<uint64_t> handles, std::optional<uint64_t> root)
{
    return created && exited && *exited >= created && *exited <= INT64_MAX && threads == 0ULL &&
           handles == 0ULL && root == 0ULL;
}

// A complete file inventory can exclude a second BFE host when a loader page
// is missing. Never select a BFE instance by file name alone.
inline std::optional<PolicyStoreModules> CheckServiceMappings(std::span<const ResourceMapping> files,
                                                             bool complete, uint64_t host, uint64_t knownBase)
{
    if (!complete || !host)
    {
        return {};
    }
    bool image = false;
    bool runtime = false;
    bool bfe = false;
    PolicyStoreModules modules;
    for (const auto &file : files)
    {
        if (file.Process != host || !file.Address)
        {
            return {};
        }
        if (file.Name == L"bfe.dll")
        {
            if (bfe || file.Address != knownBase)
            {
                return {};
            }
            bfe = true;
        }
        image |= file.Name == L"svchost.exe";
        runtime |= file.Name == L"ntdll.dll";
        modules.Store |= file.Name == L"polstore.dll" || file.Name == L"polstore.dll.mui";
        modules.Service |= file.Name == L"ipsecsvc.dll";
    }
    if (!image || !runtime || bfe != (knownBase != 0))
    {
        return {};
    }
    return modules;
}

class BfeResourceResolver
{
  public:
    BfeResourceResolver(ResourceMemory &memory, const ResourceLayout &layout, const std::vector<ResourceMapping> &mappings)
        : memory_(memory)
    {
        for (const auto &mapping : mappings)
        {
            auto source = std::make_unique<Source>();
            source->Mapping = mapping;
            source->File = std::make_unique<SectionFileReader>(memory, layout);
            source->Pe = std::make_unique<PeResources>(*source->File);
            source->Ready = source->File->Initialize(mapping) && source->Pe->Initialize();
            if (source->Ready)
            {
                source->Mui = source->Pe->Mui();
                source->Ready = source->Mui.has_value() || source->Pe->Error == L"ResourceTypeNotFound";
            }
            sources_.push_back(std::move(source));
        }
    }

    knjson::Value Resolve(const std::wstring &raw)
    {
        if (const auto found = cache_.find(raw); found != cache_.end())
        {
            return found->second;
        }
        auto result = knjson::Value::MakeObject();
        result.Set(L"state", knjson::Value(L"UnsupportedIndirectSyntax"));
        const auto reference = ParseIndirectResource(raw);
        if (!reference)
        {
            return result;
        }
        result.Set(L"module", knjson::Value(reference->Module));
        result.Set(L"id", knjson::Value(std::to_wstring(reference->Id)));
        if (cache_.size() >= 1024 || !memory_.Check())
        {
            result.Set(L"state", knjson::Value(cache_.size() >= 1024 ? L"ResourceReferenceLimit" : L"ResourceReadStopped"));
            return result;
        }
        result.Set(L"state", knjson::Value(L"ResourceModuleNotMapped"));
        if (std::count_if(sources_.begin(), sources_.end(), [&](const auto &source)
        {
            return source->Mapping.Name == reference->Module;
        }) > 1)
        {
            result.Set(L"state", knjson::Value(L"ResourceModuleAmbiguous"));
            return result;
        }
        Source *selected = nullptr;
        Source *empty = nullptr;
        uint16_t emptyUnits = 0;
        uint32_t emptyLanguage = 0;
        size_t muiCount = 0;
        std::optional<std::wstring> value;
        uint32_t language = 0;
        for (const auto &base : sources_)
        {
            if (base->Mapping.Name != reference->Module)
            {
                continue;
            }
            if (!base->Ready)
            {
                result.Set(L"state", knjson::Value(base->File->Error.empty() ? base->Pe->Error : base->File->Error));
                continue;
            }
            if (base->Mui && base->Mui->Type != 0x11)
            {
                result.Set(L"state", knjson::Value(L"ResourceModuleTypeMismatch"));
                continue;
            }
            if (!base->Mui)
            {
                const auto direct = base->Pe->String(reference->Id, language);
                if (direct)
                {
                    selected = base.get();
                    value = direct;
                    break;
                }
                result.Set(L"state", knjson::Value(base->Pe->Error));
                continue;
            }
            result.Set(L"state", knjson::Value(L"ResourceMuiNotMapped"));
            for (const auto &mui : sources_)
            {
                if (mui->Mapping.Name != reference->Module + L".mui")
                {
                    continue;
                }
                ++muiCount;
                if (!mui->Ready || !mui->Mui || mui->Mui->Type != 0x12 || mui->Mui->Checksums != base->Mui->Checksums)
                {
                    result.Set(L"state", knjson::Value(L"ResourceMuiMismatchOrUnavailable"));
                    continue;
                }
                uint32_t candidateLanguage = 0;
                uint16_t units = 0;
                const auto candidate = mui->Pe->String(reference->Id, candidateLanguage, &units);
                if (!candidate && mui->Pe->Error != L"ResourceStringEmptyOrAbsent")
                {
                    result.Set(L"state", knjson::Value(mui->File->Error.empty() ? mui->Pe->Error : mui->File->Error));
                    continue;
                }
                const auto locale = LocaleNameToLCID(mui->Mui->Language.c_str(), 0);
                if (locale == 0 || LANGIDFROMLCID(locale) != candidateLanguage)
                {
                    result.Set(L"state", knjson::Value(L"ResourceLanguageMismatch"));
                    continue;
                }
                // A validated blank slot is evidence too. Do not prefer text from
                // another mapping just because it is nonempty.
                if ((candidate && empty) || (!candidate && selected))
                {
                    result.Set(L"state", knjson::Value(L"ResourceLanguageOrValueAmbiguous"));
                    return result;
                }
                if (!candidate)
                {
                    empty = mui.get();
                    emptyUnits = units;
                    emptyLanguage = candidateLanguage;
                    result.Set(L"state", knjson::Value(L"ResourceStringEmptyOrAbsent"));
                    continue;
                }
                if (selected && (language != candidateLanguage || value != candidate || selected->Mui->Language != mui->Mui->Language))
                {
                    result.Set(L"state", knjson::Value(L"ResourceLanguageOrValueAmbiguous"));
                    return result;
                }
                selected = mui.get();
                value = candidate;
                language = candidateLanguage;
            }
        }
        if (!selected && empty && muiCount == 1 && memory_.Check())
        {
            selected = empty;
            language = emptyLanguage;
            result.Set(L"storedUnits", knjson::Value(std::to_wstring(emptyUnits)));
        }
        if (selected && memory_.Check())
        {
            if (value)
            {
                result.Set(L"state", knjson::Value(L"Resolved"));
                result.Set(L"value", knjson::Value(*value));
            }
            result.Set(L"source", knjson::Value(L"TargetSectionPhysical"));
            result.Set(L"languageId", knjson::Value(Hex(language)));
            result.Set(L"language", selected->Mui ? knjson::Value(selected->Mui->Language) : knjson::Value());
            result.Set(L"file", knjson::Value(selected->Mapping.Path));
            result.Set(L"process", knjson::Value(Hex(selected->Mapping.Process)));
            result.Set(L"mapping", knjson::Value(Hex(selected->Mapping.Address)));
        }
        cache_.emplace(raw, result);
        return result;
    }

  private:
    struct Source
    {
        ResourceMapping Mapping;
        std::unique_ptr<SectionFileReader> File;
        std::unique_ptr<PeResources> Pe;
        std::optional<MuiConfiguration> Mui;
        bool Ready = false;
    };
    ResourceMemory &memory_;
    std::vector<std::unique_ptr<Source>> sources_;
    std::map<std::wstring, knjson::Value> cache_;
};

// Restrict localization to the rows being published and the references
// joined to those rows. All table entries still undergo identity checks.
struct BfeResourceScope
{
    std::set<std::wstring> Providers;
    std::set<std::wstring> Sublayers;
    std::set<std::wstring> Filters;
    std::set<std::wstring> Callouts;
    bool AllProviders = false;
    bool AllSublayers = false;
    bool Layers = false;

    bool Includes(const BfeRecord &record) const
    {
        switch (record.Type)
        {
        case 0:
            return AllProviders || Providers.contains(record.Key);
        case 2:
            return AllSublayers || Sublayers.contains(record.Key);
        case 3:
            return Layers;
        case 4:
            return Callouts.contains(std::to_wstring(record.Id));
        case 5:
            return Filters.contains(std::to_wstring(record.Id));
        default:
            return false;
        }
    }

    BfeResourceScope(const WfpSelection &selection, const knjson::Value &runtime, const std::vector<BfeRecord> &records)
    {
        AllProviders = selection.Kinds.contains(L"providers");
        AllSublayers = selection.Kinds.contains(L"sublayers");
        Layers = selection.Kinds.contains(L"layers");
        for (const auto &row : runtime.Items())
        {
            const auto kind = row.Get(L"kind").AsString(L"");
            if (kind == L"filters" && selection.Kinds.contains(kind))
            {
                Filters.insert(row.Get(L"filterId").AsString(L""));
            }
            else if (kind == L"callouts" && selection.Kinds.contains(kind))
            {
                Callouts.insert(row.Get(L"calloutId").AsString(L""));
            }
        }
        for (const auto &record : records)
        {
            if ((record.Type == 2 && AllSublayers) || ((record.Type == 4 || record.Type == 5) && Includes(record)))
            {
                Providers.insert(record.Row.Get(L"providerKey").AsString(L""));
                if (record.Type == 5)
                {
                    Sublayers.insert(record.Row.Get(L"subLayer").AsString(L""));
                }
            }
        }
    }
};

inline bool ReadSelectedBfeTables(BfeReader &read, const TargetArchitecture &architecture, uint64_t module, uint64_t manager,
                                  const WfpSelection &selection, const knjson::Value &runtime, std::vector<BfeRecord> &records)
{
    // Discover consumers before their joins. Keep the published table order.
    for (const auto type : {5u, 4u, 3u, 2u, 0u})
    {
        if (!selection.NeedsTable(type))
        {
            continue;
        }
        const BfeResourceScope scope(selection, runtime, records);
        std::vector<BfeRecord> table;
        if (!ReadBfeTable(read, architecture, module, manager, type, table, [&](const BfeRecord &record)
        {
            return scope.Includes(record);
        }))
        {
            return false;
        }
        records.insert(records.begin(), std::make_move_iterator(table.begin()), std::make_move_iterator(table.end()));
    }
    return true;
}

inline bool BfeProviderLabel(BfeRecord &record)
{
    auto &row = record.Row;
    if (record.Type != 0 || row.Get(L"nameState").AsString(L"") != L"IndirectResource" ||
        !row.Get(L"nameRaw").IsString())
    {
        return false;
    }
    const auto state = row.Get(L"nameResource").Get(L"state").AsString(L"");
    // The SDK identifier belongs to the provider GUID, never to a resource ID.
    if (state == L"ResourceStringEmptyOrAbsent" &&
        record.Key == L"{3CC2631F-2D5D-43A0-B174-614837D863A1}")
    {
        row.Set(L"name", knjson::Value(L"FWPM_PROVIDER_MPSSVC_APP_ISOLATION"));
        row.Set(L"nameState", knjson::Value(L"SdkProviderKey"));
        return true;
    }
    if ((state == L"ResourceModuleNotMapped" || state == L"ResourceMuiNotMapped" || state == L"ResourceDiscoveryIncomplete") &&
        row.Get(L"serviceNameState").AsString(L"") == L"Present" && !row.Get(L"serviceName").AsString(L"").empty())
    {
        const auto service = row.Get(L"serviceName");
        row.Set(L"name", service);
        row.Set(L"nameState", knjson::Value(L"TargetServiceName"));
        return true;
    }
    return false;
}

inline bool PolicyAgentIdentity(const BfeRecord &record)
{
    return record.Type == 0 && record.Key == L"{AA6A7D87-7F8F-4D2A-BE53-FDA555CD5FE3}" &&
           record.Row.Get(L"key").AsString(L"") == record.Key &&
           record.Row.Get(L"serviceNameState").AsString(L"") == L"Present" &&
           _wcsicmp(record.Row.Get(L"serviceName").AsString(L"").c_str(), L"PolicyAgent") == 0;
}

// A display substitute is not a translation. Only accept the complete, observed
// provider identity and the specific resource failure it can explain.
inline bool CompleteBfeProviderDisplay(BfeRecord &record, bool policyScopeChecked = false)
{
    auto &row = record.Row;
    if (record.Type != 0 || record.Key.empty() || row.Get(L"key").AsString(L"") != record.Key ||
        row.Get(L"serviceNameState").AsString(L"") != L"Present")
    {
        return false;
    }
    const auto service = row.Get(L"serviceName").AsString(L"");
    const auto &name = row.Get(L"nameResource");
    const auto &description = row.Get(L"descriptionResource");
    if (record.Key == L"{3CC2631F-2D5D-43A0-B174-614837D863A1}")
    {
        return _wcsicmp(service.c_str(), L"mpssvc") == 0 &&
               row.Get(L"nameRaw").AsString(L"") == L"@bfe.dll,-1217" &&
               row.Get(L"nameState").AsString(L"") == L"SdkProviderKey" &&
               name.Get(L"state").AsString(L"") == L"ResourceStringEmptyOrAbsent" &&
               name.Get(L"storedUnits").AsString(L"") == L"0" &&
               name.Get(L"source").AsString(L"") == L"TargetSectionPhysical" &&
               row.Get(L"descriptionRaw").AsString(L"") == L"@bfe.dll,-1224" &&
               description.Get(L"state").AsString(L"") == L"Resolved" &&
               !name.Get(L"file").AsString(L"").empty() &&
               name.Get(L"file").AsString(L"") == description.Get(L"file").AsString(L"");
    }
    const auto mappingGap = [policyScopeChecked](const knjson::Value &resource)
    {
        const auto state = resource.Get(L"state").AsString(L"");
        return state == L"ResourceModuleNotMapped" || state == L"ResourceMuiNotMapped" ||
               (policyScopeChecked && state == L"ResourceDiscoveryIncomplete");
    };
    if (!PolicyAgentIdentity(record) ||
        row.Get(L"nameRaw").AsString(L"") != L"@polstore.dll,-5013" ||
        row.Get(L"descriptionRaw").AsString(L"") != L"@polstore.dll,-5014" ||
        row.Get(L"nameState").AsString(L"") != L"TargetServiceName" ||
        row.Get(L"descriptionState").AsString(L"") != L"IndirectResource" ||
        !mappingGap(name) || !mappingGap(description))
    {
        return false;
    }
    row.Set(L"description", knjson::Value(L"WFP provider " + record.Key + L" for service " + service));
    row.Set(L"descriptionState", knjson::Value(L"TargetProviderIdentity"));
    return true;
}

struct BfeDisplayCoverage
{
    std::set<std::wstring> Substituted;
    std::set<std::wstring> Missing;

    void Include(BfeRecord &record, bool policyScopeChecked = false)
    {
        const bool covered = CompleteBfeProviderDisplay(record, policyScopeChecked);
        for (const auto field : {L"name", L"description"})
        {
            const auto raw = record.Row.Get(std::wstring(field) + L"Raw").AsString(L"");
            const auto &resource = record.Row.Get(std::wstring(field) + L"Resource");
            if (raw.empty() || resource.Get(L"state").AsString(L"") == L"Resolved")
            {
                continue;
            }
            // The same raw reference may also occur on an unrelated record.
            if (!covered)
            {
                Missing.insert(raw);
                Substituted.erase(raw);
            }
            else if (!Missing.contains(raw))
            {
                Substituted.insert(raw);
            }
        }
    }
};

// Only a completed PolicyAgent scope with neither file mapped can reach this
// path. Never replace a resident translation, an invalid mapping or half a pair.
inline bool ApplyPolicyStoreProfile(std::map<std::wstring, knjson::Value> &resources)
{
    namespace profile = build3501::polstore;
    const auto name = resources.find(L"@polstore.dll,-5013");
    const auto description = resources.find(L"@polstore.dll,-5014");
    const auto anchor = resources.find(L"@bfe.dll,-1224");
    if (name == resources.end() || description == resources.end() || anchor == resources.end() ||
        name->second.Get(L"state").AsString(L"") != L"ResourceDiscoveryIncomplete" ||
        description->second.Get(L"state").AsString(L"") != L"ResourceDiscoveryIncomplete" ||
        anchor->second.Get(L"state").AsString(L"") != L"Resolved" ||
        anchor->second.Get(L"source").AsString(L"") != L"TargetSectionPhysical" ||
        anchor->second.Get(L"language").AsString(L"") != profile::Language ||
        anchor->second.Get(L"languageId").AsString(L"") != Hex(0x412))
    {
        return false;
    }
    // Reject competing BFE locale evidence even if the anchor matches.
    for (const auto &[raw, resource] : resources)
    {
        if (resource.Get(L"module").AsString(L"") != L"bfe.dll")
        {
            continue;
        }
        const auto state = resource.Get(L"state").AsString(L"");
        if (state == L"ResourceLanguageOrValueAmbiguous" || state == L"ResourceLanguageMismatch" ||
            (resource.Get(L"source").AsString(L"") == L"TargetSectionPhysical" &&
             (resource.Get(L"language").AsString(L"") != profile::Language ||
              resource.Get(L"languageId").AsString(L"") != Hex(0x412))))
        {
            return false;
        }
    }
    const auto fill = [](knjson::Value &resource, const wchar_t *text)
    {
        resource.Set(L"targetLookupState", knjson::Value(L"ResourceDiscoveryIncomplete"));
        resource.Set(L"state", knjson::Value(L"Resolved"));
        resource.Set(L"value", knjson::Value(text));
        resource.Set(L"storedUnits", knjson::Value(std::to_wstring(std::wstring_view(text).size())));
        resource.Set(L"source", knjson::Value(L"GuestMuiProfile"));
        resource.Set(L"file", knjson::Value(L"polstore.dll.mui"));
        resource.Set(L"language", knjson::Value(profile::Language));
        resource.Set(L"languageId", knjson::Value(Hex(0x412)));
        resource.Set(L"moduleSha256", knjson::Value(profile::ModuleSha256));
        resource.Set(L"muiSha256", knjson::Value(profile::MuiSha256));
    };
    fill(name->second, profile::Name5013);
    fill(description->second, profile::Description5014);
    return true;
}

inline void ResolveBfeResources(ResourceMemory &memory, const ResourceLayout &layout, const std::vector<uint64_t> &processes,
                                std::vector<BfeRecord> &records, knjson::Value &analysis, const BfeResourceScope *scope = nullptr,
                                size_t policyOwners = 0, bool verified3501 = false)
{
    std::set<std::wstring> wanted;
    std::set<std::wstring> references;
    bool textComplete = true;
    bool policyPairOnly = policyOwners > 0 && policyOwners < processes.size();
    for (const auto &record : records)
    {
        if (scope && !scope->Includes(record))
        {
            continue;
        }
        for (const auto field : {L"name", L"description", L"serviceName"})
        {
            const auto state = record.Row.Get(std::wstring(field) + L"State").AsString(L"");
            if (state == L"Unreadable" || state == L"InvalidUtf16" || state == L"UnterminatedOrTooLong")
            {
                textComplete = false;
            }
            if (std::wstring_view(field) == L"serviceName")
            {
                continue;
            }
            const auto raw = record.Row.Get(field).AsString(L"");
            if (!raw.empty() && raw[0] == L'@')
            {
                references.insert(raw);
                if (const auto parsed = ParseIndirectResource(raw))
                {
                    wanted.insert(parsed->Module);
                    wanted.insert(parsed->Module + L".mui");
                    if (parsed->Module == L"polstore.dll" && (!PolicyAgentIdentity(record) ||
                        record.Row.Get(L"name").AsString(L"") != L"@polstore.dll,-5013" ||
                        record.Row.Get(L"description").AsString(L"") != L"@polstore.dll,-5014"))
                    {
                        policyPairOnly = false;
                    }
                }
            }
        }
    }
    ResourceMappingCatalog catalog(memory, layout);
    size_t scanned = 0;
    if (!processes.empty() && !wanted.empty())
    {
        catalog.Scan(processes.front(), wanted);
        ++scanned;
    }
    BfeResourceResolver resolver(memory, layout, catalog.Mappings);
    std::map<std::wstring, knjson::Value> resolved;
    std::set<std::wstring> fallbackNames;
    for (const auto &raw : references)
    {
        auto value = resolver.Resolve(raw);
        const auto state = value.Get(L"state").AsString(L"");
        if (state == L"ResourceModuleNotMapped" || state == L"ResourceMuiNotMapped")
        {
            if (const auto parsed = ParseIndirectResource(raw))
            {
                fallbackNames.insert(parsed->Module);
                fallbackNames.insert(parsed->Module + L".mui");
            }
        }
        resolved.emplace(raw, std::move(value));
    }
    size_t mappings = catalog.Mappings.size();
    bool policyScopeChecked = false;
    if (!fallbackNames.empty() && !memory.Budget.Stopped)
    {
        WalkBudget fallbackBudget;
        fallbackBudget.Cancelled = memory.Budget.Cancelled;
        fallbackBudget.StartTraversal(std::chrono::steady_clock::now(), std::chrono::seconds(60));
        ResourceMemory fallbackMemory(memory.Reader, memory.Architecture, fallbackBudget);
        ResourceMappingCatalog fallback(fallbackMemory, layout);
        auto missing = fallbackNames;
        std::vector<ResourceMapping> combined;
        std::set<uint64_t> controlAreas;
        for (const auto &mapping : catalog.Mappings)
        {
            if (fallbackNames.contains(mapping.Name))
            {
                combined.push_back(mapping);
                controlAreas.insert(mapping.ControlArea);
                missing.erase(mapping.Name);
            }
        }
        bool scoped = false;
        for (size_t i = 1; i < processes.size() && !missing.empty() && fallbackMemory.Check(); ++i)
        {
            // Loader coverage does not prove the absence of data-only mappings.
            // Narrow only this exact service pair, never an unrelated lookup or a half-found pair.
            if (policyPairOnly && i == policyOwners && missing.size() == 2 &&
                missing.contains(L"polstore.dll") && missing.contains(L"polstore.dll.mui"))
            {
                scoped = true;
                break;
            }
            fallback.Scan(processes[i], fallbackNames);
            ++scanned;
            for (const auto &mapping : fallback.Mappings)
            {
                missing.erase(mapping.Name);
            }
        }
        mappings += fallback.Mappings.size();
        analysis.Set(L"resourceFallbackNodes", knjson::Value(std::to_wstring(fallback.Nodes)));
        // An intentional scope limit and an unreadable mapping both leave the
        // global catalog incomplete. Only the first can justify a display label.
        const bool scansComplete = catalog.Complete && fallback.Complete && !fallbackBudget.Stopped && !memory.Budget.Stopped;
        policyScopeChecked = scoped && scansComplete;
        const auto reason = !scansComplete ? L"MappingScanIncomplete" : scoped ? L"PolicyServiceHostsChecked" :
                            missing.empty() ? L"MappingsFound" : L"EndOfCandidates";
        analysis.Set(L"resourceFallbackStop", knjson::Value(fallbackBudget.Stopped ? fallbackBudget.Report.Collected.StopReason : reason));
        catalog.Complete = scansComplete && !scoped;
        for (const auto &mapping : fallback.Mappings)
        {
            if (controlAreas.insert(mapping.ControlArea).second)
            {
                combined.push_back(mapping);
            }
        }
        for (const auto target : {L"polstore.dll", L"polstore.dll.mui"})
        {
            const bool mapped = std::any_of(combined.begin(), combined.end(), [&](const ResourceMapping &mapping)
            {
                return mapping.Name == target;
            });
            if (fallbackNames.contains(target))
            {
                analysis.Set(std::wstring_view(target) == L"polstore.dll" ? L"policyStoreMapped" : L"policyStoreMuiMapped",
                             knjson::Value(mapped));
            }
        }
        if (WfpTerminalRead(fallbackBudget.Report.State))
        {
            memory.Budget.Stop(fallbackBudget.Report.State, L"ResourceReadStopped");
        }
        BfeResourceResolver retry(memory, layout, combined);
        for (auto &[raw, value] : resolved)
        {
            const auto state = value.Get(L"state").AsString(L"");
            if (state == L"ResourceModuleNotMapped" || state == L"ResourceMuiNotMapped")
            {
                value = retry.Resolve(raw);
                const auto retryState = value.Get(L"state").AsString(L"");
                if (!catalog.Complete && (retryState == L"ResourceModuleNotMapped" || retryState == L"ResourceMuiNotMapped"))
                {
                    value.Set(L"state", knjson::Value(L"ResourceDiscoveryIncomplete"));
                }
            }
        }
        if (fallbackBudget.Stopped && !memory.Budget.Stopped && !missing.empty())
        {
            memory.Budget.Stop(Status::Partial, L"ResourceFallbackBudget");
        }
    }
    if (!catalog.Complete)
    {
        for (auto &[raw, value] : resolved)
        {
            const auto state = value.Get(L"state").AsString(L"");
            if (state == L"ResourceModuleNotMapped" || state == L"ResourceMuiNotMapped")
            {
                value.Set(L"state", knjson::Value(L"ResourceDiscoveryIncomplete"));
            }
        }
    }
    if (verified3501 && policyScopeChecked && memory.Check())
    {
        ApplyPolicyStoreProfile(resolved);
    }
    size_t successful = 0;
    size_t profiled = 0;
    size_t substituted = 0;
    for (const auto &[raw, value] : resolved)
    {
        if (value.Get(L"state").AsString(L"") == L"Resolved")
        {
            ++successful;
            profiled += value.Get(L"source").AsString(L"") == L"GuestMuiProfile";
        }
    }
    if (!WfpTerminalRead(memory.Budget.Report.State))
    {
        auto staged = records;
        BfeDisplayCoverage display;
        size_t fallbackLabels = 0;
        size_t units = 0;
        for (auto &record : staged)
        {
            if (scope && !scope->Includes(record))
            {
                units += record.Row.Write().size();
                continue;
            }
            for (const auto field : {L"name", L"description"})
            {
                const auto raw = record.Row.Get(field).AsString(L"");
                if (const auto found = resolved.find(raw); found != resolved.end())
                {
                    auto metadata = knjson::Value::MakeObject();
                    for (const auto &[key, value] : found->second.Fields())
                    {
                        if (key != L"value")
                        {
                            metadata.Set(key, value);
                        }
                    }
                    record.Row.Set(std::wstring(field) + L"Raw", knjson::Value(raw));
                    record.Row.Set(std::wstring(field) + L"Resource", metadata);
                    if (found->second.Get(L"state").AsString(L"") == L"Resolved")
                    {
                        record.Row.Set(field, found->second.Get(L"value"));
                        record.Row.Set(std::wstring(field) + L"State", knjson::Value(L"ResolvedResource"));
                    }
                }
            }
            if (BfeProviderLabel(record))
            {
                ++fallbackLabels;
            }
            display.Include(record, policyScopeChecked);
            units += record.Row.Write().size();
        }
        if (units <= 2 * 1024 * 1024)
        {
            records = std::move(staged);
            substituted = display.Substituted.size();
            analysis.Set(L"providerFallbackLabels", knjson::Value(std::to_wstring(fallbackLabels)));
            if (profiled != 0)
            {
                analysis.Set(L"resourceProfileResolved", knjson::Value(std::to_wstring(profiled)));
                analysis.Set(L"resourceTargetResolved", knjson::Value(std::to_wstring(successful - profiled)));
            }
        }
        else
        {
            successful = 0;
            memory.Budget.Stop(Status::Partial, L"BfeResourceOutputBudget");
        }
    }
    analysis.Set(L"resourceReferences", knjson::Value(std::to_wstring(references.size())));
    analysis.Set(L"resourceResolved", knjson::Value(std::to_wstring(successful)));
    analysis.Set(L"resourceUnresolved", knjson::Value(std::to_wstring(references.size() - successful)));
    analysis.Set(L"resourceFallbacks", knjson::Value(std::to_wstring(substituted)));
    analysis.Set(L"localizationComplete", knjson::Value(textComplete && !memory.Budget.Stopped && successful == references.size()));
    analysis.Set(L"displayComplete", knjson::Value(textComplete && !memory.Budget.Stopped && successful + substituted == references.size()));
    analysis.Set(L"resourceMappings", knjson::Value(std::to_wstring(mappings)));
    analysis.Set(L"resourceProcessesScanned", knjson::Value(std::to_wstring(scanned)));
    analysis.Set(L"resourceCatalogComplete", knjson::Value(catalog.Complete));
    if (!memory.Budget.Stopped && successful + substituted != references.size())
    {
        memory.Budget.Stop(Status::Partial, L"BfeResourceUnavailable");
    }
}
} // namespace kncore
