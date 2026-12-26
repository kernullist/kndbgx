#include "CollectorSupport.h"
#include "../core/WfpProfile.h"
#include "../core/WfpRead.h"
#include "../core/BfeRead.h"
#include "../core/BfeResources.h"
#include "../engine/ContextGuard.h"
#include "../engine/BfeTranslation.h"

namespace kncmd
{
namespace
{
void RecordWfpTime(knjson::Value &analysis, const wchar_t *key, std::chrono::steady_clock::time_point start)
{
    const auto elapsed = std::chrono::steady_clock::now() - start;
    analysis.Set(key, knjson::Value(std::to_wstring(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count())));
}

bool LoadResourceLayout(knengine::LayoutResolver &resolver, kncore::ResourceLayout &layout)
{
    using namespace kncore;
    const auto field = [&](const wchar_t *type, const wchar_t *name)
    {
        return resolver.Field(L"nt", type, name);
    };
    const auto node = field(L"_MMVAD_SHORT", L"VadNode");
    bool ok = node && node->Offset == 0 && node->Size == 24;
    ok &= layout.Add(L"root", NestedField(field(L"_EPROCESS", L"VadRoot"), field(L"_RTL_AVL_TREE", L"Root")), 8);
    ok &= layout.Add(L"left", field(L"_RTL_BALANCED_NODE", L"Left"), 8);
    ok &= layout.Add(L"right", field(L"_RTL_BALANCED_NODE", L"Right"), 8);
    ok &= layout.Add(L"start", field(L"_MMVAD_SHORT", L"StartingVpn"), 4);
    ok &= layout.Add(L"startHigh", field(L"_MMVAD_SHORT", L"StartingVpnHigh"), 1);
    ok &= layout.Add(L"private", NestedField(field(L"_MMVAD_SHORT", L"u"), field(L"_MMVAD_FLAGS", L"PrivateMemory")), 4, true);
    ok &= layout.Add(L"subsection", field(L"_MMVAD", L"Subsection"), 8);
    ok &= layout.Add(L"control", field(L"_SUBSECTION", L"ControlArea"), 8);
    ok &= layout.Add(L"pteBase", field(L"_SUBSECTION", L"SubsectionBase"), 8);
    ok &= layout.Add(L"next", field(L"_SUBSECTION", L"NextSubsection"), 8);
    ok &= layout.Add(L"sector", field(L"_SUBSECTION", L"StartingSector"), 4);
    ok &= layout.Add(L"sectorHigh", NestedField(field(L"_SUBSECTION", L"SubsectionFlags"), field(L"_MMSUBSECTION_FLAGS", L"StartingSector4132")), 4, true);
    ok &= layout.Add(L"sectors", field(L"_SUBSECTION", L"NumberOfFullSectors"), 4);
    ok &= layout.Add(L"tail", NestedField(field(L"_SUBSECTION", L"SubsectionFlags"), field(L"_MMSUBSECTION_FLAGS", L"SectorEndOffset")), 4, true);
    ok &= layout.Add(L"ptes", field(L"_SUBSECTION", L"PtesInSubsection"), 4);
    ok &= layout.Add(L"unusedPtes", field(L"_SUBSECTION", L"UnusedPtes"), 4);
    ok &= layout.Add(L"image", NestedField(field(L"_CONTROL_AREA", L"u"), field(L"_MMSECTION_FLAGS", L"Image")), 4, true);
    ok &= layout.Add(L"filePointer", NestedField(field(L"_CONTROL_AREA", L"FilePointer"), field(L"_EX_FAST_REF", L"Object")), 8);
    ok &= layout.Add(L"refCount", field(L"_EX_FAST_REF", L"RefCnt"), 8, true);
    ok &= layout.Add(L"fileName", field(L"_FILE_OBJECT", L"FileName"), 16);
    ok &= layout.Add(L"valid", field(L"_MMPTE_HARDWARE", L"Valid"), 8, true);
    ok &= layout.Add(L"hardwarePfn", field(L"_MMPTE_HARDWARE", L"PageFrameNumber"), 8, true);
    ok &= layout.Add(L"transition", field(L"_MMPTE_TRANSITION", L"Transition"), 8, true);
    ok &= layout.Add(L"prototype", field(L"_MMPTE_TRANSITION", L"Prototype"), 8, true);
    ok &= layout.Add(L"transitionPfn", field(L"_MMPTE_TRANSITION", L"PageFrameNumber"), 8, true);
    if (ok)
    {
        ok = *layout.Fields.at(L"refCount").BitOffset == 0 && *layout.Fields.at(L"refCount").BitWidth <= 8 &&
             *layout.Fields.at(L"hardwarePfn").BitWidth <= 40 && *layout.Fields.at(L"transitionPfn").BitWidth <= 40;
    }
    return ok;
}

void CollectBfeMetadata(Ctx &ctx, const kncore::TargetArchitecture &architecture, kncore::WalkBudget &budget,
                        std::vector<kncore::BfeRecord> &records, knjson::Value &analysis, const kncore::WfpSelection &selection,
                        const knjson::Value &runtime, bool wfp3501)
{
    using namespace kncore;
    const auto discoveryStart = std::chrono::steady_clock::now();
    knengine::ContextGuard restore(ctx.Session);
    CollectionReadGuard setup(ctx.Session, budget);
    knengine::LayoutResolver layout(ctx.Session, setup);
    uint64_t process = 0;
    uint64_t module = 0;
    uint64_t pid = 0;
    uint64_t processDtb = 0;
    uint64_t candidates = 0;
    const wchar_t *profileVerified = nullptr;
    static EpochValue<BfeLoaderExclusions> excludedHosts;
    const auto generation = knengine::Epochs().MemoryGeneration();
    const auto stamp = ctx.Session.RefreshStamp();
    const auto sameStop = [&]()
    {
        return stamp.Context.Complete() && knengine::SessionObserverReady() &&
               knengine::Epochs().State() == SessionState::ReadyStopped && knengine::Epochs().Stamp() == stamp &&
               knengine::Epochs().MemoryGeneration() == generation;
    };
    size_t reused = 0;
    bool translated = false;
    do
    {
        if (!restore.Valid())
        {
            budget.Stop(Status::Unavailable, L"BfeContextCaptureFailed");
            break;
        }
        const auto pebField = layout.Field(L"nt", L"_EPROCESS", L"Peb");
        const auto ldrField = layout.Field(L"nt", L"_PEB", L"Ldr");
        const auto listField = layout.Field(L"nt", L"_PEB_LDR_DATA", L"InLoadOrderModuleList");
        const auto linksField = layout.Field(L"nt", L"_LDR_DATA_TABLE_ENTRY", L"InLoadOrderLinks");
        const auto baseField = layout.Field(L"nt", L"_LDR_DATA_TABLE_ENTRY", L"DllBase");
        const auto nameField = layout.Field(L"nt", L"_LDR_DATA_TABLE_ENTRY", L"BaseDllName");
        if (!pebField || pebField->Size != 8 || !ldrField || ldrField->Offset != 0x18 || ldrField->Size != 8 ||
            !listField || listField->Offset != 0x10 || !linksField || linksField->Offset != 0 ||
            !baseField || baseField->Offset != 0x30 || baseField->Size != 8 ||
            !nameField || nameField->Offset != 0x58 || nameField->Size != 16)
        {
            budget.Stop(Status::Unavailable, L"BfeProcessLayoutUnavailable");
            break;
        }
        std::vector<ProcRow> processes;
        CmdText inventory;
        BfeDiscoveryWindow discovery(budget);
        const auto inventoryStart = std::chrono::steady_clock::now();
        CollectProcesses(ctx.Session, layout, &processes, inventory, budget.Deadline);
        RecordWfpTime(analysis, L"bfeInventoryMilliseconds", inventoryStart);
        const auto &progress = inventory.Details.Collected;
        analysis.Set(L"bfeInventoryReason", knjson::Value(progress.StopReason));
        analysis.Set(L"bfeInventoryVisited", knjson::Value(std::to_wstring(progress.Visited)));
        if (inventory.Details.State != Status::Success || !inventory.Details.Collected.Complete)
        {
            ctx.Out.AddLine(L"[wfp.bfe.inventory] visited=" + std::to_wstring(progress.Visited) +
                            L" state=" + StatusName(inventory.Details.State) + L" reason=" + progress.StopReason);
            budget.Stop(WfpTerminalRead(inventory.Details.State) ? inventory.Details.State : Status::Unavailable,
                        L"BfeProcessInventoryIncomplete");
            break;
        }
        using Clock = std::chrono::steady_clock;
        const bool eligible = inventory.Details.Consistency == L"stopped" && inventory.Details.Stamp == stamp && sameStop();
        const auto loaderStart = Clock::now();
        Clock::duration translationTime{};
        Clock::duration completedTranslation{};
        Clock::duration contextTime{};
        size_t translations = 0;
        uint64_t activeDtb = 0;
        knengine::BfeTranslation translation(ctx.Session, architecture, budget, eligible, sameStop,
            [&](uint64_t address) -> std::optional<uint64_t>
        {
            ULONG64 physical = 0;
            return ctx.Session.TranslateVirtual(address, &physical) ? std::optional<uint64_t>(physical) : std::nullopt;
        });
        const auto translate = [&](uint64_t address) -> std::optional<uint64_t>
        {
            const auto start = Clock::now();
            const auto physical = translation.Address(address, activeDtb);
            translated |= eligible;
            translationTime += Clock::now() - start;
            ++translations;
            return physical;
        };
        BfeProcessReader processMemory(ctx.Session, translate);
        BfeReader read(processMemory, budget);
        bool discoveryComplete = true;
        std::set<uint64_t> policyStores;
        std::set<uint64_t> policyServices;
        std::set<uint64_t> missingLoaders;
        std::set<uint64_t> retiredHosts;
        uint64_t policyProbes = 0;
        const bool checkPolicyStore = selection.Kinds.contains(L"providers");
        BfeLoaderExclusions exclusions;
        if (eligible)
        {
            auto previous = excludedHosts.Get(stamp);
            if (previous && previous->Generation == generation)
            {
                exclusions = std::move(*previous);
            }
            exclusions.Generation = generation;
        }
        for (const auto &candidate : processes)
        {
            if (_wcsicmp(candidate.Image.c_str(), L"svchost.exe") != 0)
            {
                continue;
            }
            if (!read.Check())
            {
                break;
            }
            ++candidates;
            const auto peb = ReadField(setup, candidate.Eprocess, pebField);
            if (budget.Stopped)
            {
                break;
            }
            const auto key = eligible && peb ? BfeLoaderExclusions::Identity(candidate, *peb) : std::nullopt;
            if (exclusions.Contains(key, checkPolicyStore))
            {
                ++reused;
                policyProbes += checkPolicyStore;
                continue;
            }
            // A wider probe replaces a narrower one, including on read failure.
            exclusions.Record(key, std::nullopt, nullptr);
            const auto contextStart = Clock::now();
            activeDtb = candidate.DtbKnown ? candidate.DirectoryTableBase : 0;
            const bool ready = peb && *peb != 0 && ctx.Session.SystemObjects()->SetImplicitProcessDataOffset(candidate.Eprocess) == S_OK;
            contextTime += Clock::now() - contextStart;
            if (!ready)
            {
                if (!peb || *peb == 0)
                {
                    missingLoaders.insert(candidate.Eprocess);
                }
                else
                {
                    analysis.Set(L"bfeLoaderFailure", knjson::Value(L"ContextUnavailable"));
                    discoveryComplete = false;
                }
                continue;
            }
            WalkBudget probe;
            probe.Cancelled = budget.Cancelled;
            probe.StartTraversal();
            probe.Deadline = budget.Deadline;
            BfeProcessReader candidateMemory(ctx.Session, translate);
            BfeReader candidateRead(candidateMemory, probe);
            PolicyStoreModules modules;
            const auto priorTranslation = translationTime;
            const auto base = FindBfeModule(candidateRead, *peb, checkPolicyStore ? &modules : nullptr);
            if (!base)
            {
                if (WfpTerminalRead(probe.Report.State))
                {
                    budget.Stop(probe.Report.State, L"BfeProcessReadStopped");
                    break;
                }
                if (!read.Check())
                {
                    break;
                }
                if (probe.Report.Collected.StopReason == L"BfeUnreadableMemory")
                {
                    missingLoaders.insert(candidate.Eprocess);
                }
                else
                {
                    analysis.Set(L"bfeLoaderFailure", knjson::Value(probe.Report.Collected.StopReason));
                    discoveryComplete = false;
                }
                continue;
            }
            completedTranslation += translationTime - priorTranslation;
            if (!discovery.CompleteProbe(completedTranslation))
            {
                break;
            }
            exclusions.Record(key, base, checkPolicyStore ? &modules : nullptr);
            if (checkPolicyStore)
            {
                policyProbes += modules.Complete;
                if (!modules.Complete)
                {
                    missingLoaders.insert(candidate.Eprocess);
                }
                if (modules.Store)
                {
                    policyStores.insert(candidate.Eprocess);
                }
                if (modules.Service)
                {
                    policyServices.insert(candidate.Eprocess);
                }
            }
            if (*base != 0)
            {
                if (process != 0)
                {
                    budget.Stop(Status::Unavailable, L"BfeProcessAmbiguous");
                    break;
                }
                process = candidate.Eprocess;
                pid = candidate.Pid;
                module = *base;
                processDtb = activeDtb;
            }
        }
        RecordWfpTime(analysis, L"bfeLoaderMilliseconds", loaderStart);
        translation.Report(analysis);
        analysis.Set(L"bfeLoaderReused", knjson::Value(std::to_wstring(reused)));
        analysis.Set(L"bfeLoaderGaps", knjson::Value(std::to_wstring(missingLoaders.size())));
        analysis.Set(L"bfeLoaderTranslations", knjson::Value(std::to_wstring(translations)));
        analysis.Set(L"bfeLoaderTranslationMilliseconds", knjson::Value(std::to_wstring(
            std::chrono::duration_cast<std::chrono::milliseconds>(translationTime).count())));
        analysis.Set(L"bfeLoaderContextMilliseconds", knjson::Value(std::to_wstring(
            std::chrono::duration_cast<std::chrono::milliseconds>(contextTime).count())));
        if (budget.Stopped)
        {
            break;
        }
        if (!missingLoaders.empty() && process && discoveryComplete)
        {
            const auto mapStart = Clock::now();
            ResourceLayout mappings;
            knengine::SessionStatus status = {};
            ctx.Session.QueryStatus(&status);
            if (!status.Stopped || !LoadResourceLayout(layout, mappings))
            {
                budget.Stop(Status::Unavailable, L"BfeServiceMappingLayoutUnavailable");
                break;
            }
            const std::set<std::wstring> names{L"svchost.exe", L"ntdll.dll", L"bfe.dll", L"ipsecsvc.dll",
                                               L"polstore.dll", L"polstore.dll.mui"};
            ResourceMemory memory(ctx.Session, architecture, budget);
            const auto exited = layout.Field(L"nt", L"_EPROCESS", L"ExitTime");
            const auto active = layout.Field(L"nt", L"_EPROCESS", L"ActiveThreads");
            const auto handles = layout.Field(L"nt", L"_EPROCESS", L"ObjectTable");
            size_t confirmed = 0;
            for (const auto host : missingLoaders)
            {
                // Retained control areas must not suppress a second host's mappings.
                ResourceMappingCatalog catalog(memory, mappings);
                const bool complete = catalog.Scan(host, names);
                // Exited services can remain linked with a stale PEB. An empty
                // tree alone cannot distinguish this from missing evidence.
                if (complete && catalog.Nodes == 0 && host != process && exited && exited->Size == 8 &&
                    active && active->Size == 4 && handles && handles->Size == 8)
                {
                    const auto row = std::find_if(processes.begin(), processes.end(), [host](const ProcRow &item)
                    {
                        return item.Eprocess == host;
                    });
                    if (row != processes.end() && row->CreateTimeKnown &&
                        RetiredServiceHost(row->CreateTime, ReadField(setup, host, exited), ReadField(setup, host, active),
                                           ReadField(setup, host, handles), ReadField(setup, host, mappings.Fields.at(L"root"))))
                    {
                        retiredHosts.insert(host);
                        continue;
                    }
                }
                const auto verified = CheckServiceMappings(catalog.Mappings, complete, host, host == process ? module : 0);
                if (!verified)
                {
                    analysis.Set(L"bfeLoaderFailure", knjson::Value(complete ? L"MappingIdentityUnconfirmed" :
                        memory.Error.empty() ? L"MappingScanIncomplete" : memory.Error));
                    discoveryComplete = false;
                    break;
                }
                ++confirmed;
                if (checkPolicyStore)
                {
                    if (verified->Store)
                    {
                        policyStores.insert(host);
                    }
                    if (verified->Service)
                    {
                        policyServices.insert(host);
                    }
                }
            }
            RecordWfpTime(analysis, L"bfeServiceMappingMilliseconds", mapStart);
            analysis.Set(L"bfeRetiredHosts", knjson::Value(std::to_wstring(retiredHosts.size())));
            analysis.Set(L"bfeServiceMappingChecks", knjson::Value(std::to_wstring(confirmed)));
            analysis.Set(L"bfeServiceMappingReads", knjson::Value(std::to_wstring(memory.Reads)));
            if (budget.Stopped)
            {
                break;
            }
        }
        if (process == 0 || !discoveryComplete)
        {
            budget.Stop(Status::Unavailable, discoveryComplete ? L"BfeServiceNotFound" : L"BfeProcessDiscoveryIncomplete");
            break;
        }
        if (ctx.Session.SystemObjects()->SetImplicitProcessDataOffset(process) != S_OK)
        {
            budget.Stop(Status::Unavailable, L"BfeProcessContextFailed");
            break;
        }
        activeDtb = processDtb;
        ResourceLayout imageLayout;
        ResourceMemory imageMemory(ctx.Session, architecture, budget);
        SectionFileReader imageFile(imageMemory, imageLayout);
        bool imageOpened = false;
        BfeIdentitySource identity(processMemory, module, [&]() -> ByteReader *
        {
            if (!imageOpened)
            {
                knengine::SessionStatus status = {};
                ctx.Session.QueryStatus(&status);
                if (!status.Stopped || !LoadResourceLayout(layout, imageLayout))
                {
                    return nullptr;
                }
                ResourceMappingCatalog files(imageMemory, imageLayout);
                if (!files.Scan(process, {L"bfe.dll"}) || files.Mappings.size() != 1)
                {
                    return nullptr;
                }
                const auto &file = files.Mappings.front();
                if (file.Process != process || file.Address != module || !imageFile.Initialize(file))
                {
                    return nullptr;
                }
                imageOpened = true;
            }
            return &imageFile;
        });
        BfeReader checked(identity, budget);
        const bool imageVerified = VerifyBfeImage(checked, module);
        analysis.Set(L"bfeImageSectionReads", knjson::Value(std::to_wstring(identity.SectionReads)));
        if (identity.MissingRva)
        {
            analysis.Set(L"bfeImageMissingRva", knjson::Value(Hex(*identity.MissingRva)));
            analysis.Set(L"bfeImageSectionError", knjson::Value(imageFile.Error.empty() ? imageMemory.Error : imageFile.Error));
        }
        if (!imageVerified || !discovery.BeginTables())
        {
            break;
        }
        if (eligible && sameStop())
        {
            excludedHosts.Set(exclusions, stamp);
        }
        read.Build3501 = checked.Build3501;
        RecordWfpTime(analysis, L"bfeDiscoveryMilliseconds", discoveryStart);
        const auto tableStart = std::chrono::steady_clock::now();
        profileVerified = read.Profile();
        const auto manager = read.Integer(module + read.ManagerRva());
        processMemory.GroupReads = true;
        const bool tablesRead = manager && ReadSelectedBfeTables(read, architecture, module, *manager, selection, runtime, records);
        if (!read.MissingPages.empty())
        {
            auto pages = knjson::Value::MakeArray();
            for (const auto page : read.MissingPages)
            {
                pages.Push(knjson::Value(Hex(page)));
            }
            analysis.Set(L"bfeUnreadablePages", pages);
        }
        if (!tablesRead)
        {
            break;
        }
        if (!budget.Stopped)
        {
            read.BeforeRecheck();
            const auto finalManager = read.Integer(module + read.ManagerRva());
            analysis.Set(L"bfeBlockHits", knjson::Value(std::to_wstring(processMemory.BlockHits)));
            if (!finalManager || finalManager != manager)
            {
                if (!budget.Stopped)
                {
                    budget.Stop(Status::Partial, L"BfeManagerChanged");
                }
                records.clear();
            }
        }
        if (!budget.Stopped)
        {
            RecordWfpTime(analysis, L"bfeTableMilliseconds", tableStart);
            const auto resourceStart = std::chrono::steady_clock::now();
            ResourceLayout resourceLayout;
            knengine::SessionStatus resourceStatus = {};
            ctx.Session.QueryStatus(&resourceStatus);
            if (resourceStatus.Stopped && LoadResourceLayout(layout, resourceLayout))
            {
                WalkBudget resources;
                resources.Cancelled = budget.Cancelled;
                ResourceMemory resourceMemory(ctx.Session, architecture, resources);
                std::vector<uint64_t> owners{process};
                if (checkPolicyStore)
                {
                    analysis.Set(L"policyStoreLoaderProbes", knjson::Value(std::to_wstring(policyProbes)));
                    analysis.Set(L"policyStoreLoaderHosts", knjson::Value(std::to_wstring(policyStores.size())));
                    analysis.Set(L"policyServiceLoaderHosts", knjson::Value(std::to_wstring(policyServices.size())));
                    for (const auto hosts : {&policyStores, &policyServices})
                    {
                        for (const auto host : *hosts)
                        {
                            if (std::find(owners.begin(), owners.end(), host) == owners.end())
                            {
                                owners.push_back(host);
                            }
                        }
                    }
                }
                for (const auto &candidate : processes)
                {
                    if (_wcsicmp(candidate.Image.c_str(), L"services.exe") == 0)
                    {
                        owners.push_back(candidate.Eprocess);
                    }
                }
                const size_t policyOwners = checkPolicyStore && policyProbes + missingLoaders.size() == candidates && policyStores.empty() &&
                    !policyServices.empty() ? owners.size() : 0;
                for (const auto &candidate : processes)
                {
                    if (candidate.Eprocess != process && !retiredHosts.contains(candidate.Eprocess) && !policyStores.contains(candidate.Eprocess) &&
                        !policyServices.contains(candidate.Eprocess) && _wcsicmp(candidate.Image.c_str(), L"svchost.exe") == 0)
                    {
                        owners.push_back(candidate.Eprocess);
                    }
                }
                const BfeResourceScope scope(selection, runtime, records);
                ResolveBfeResources(resourceMemory, resourceLayout, owners, records, analysis, &scope, policyOwners,
                                    wfp3501 && read.Build3501);
                resources.Complete();
                RecordWfpTime(analysis, L"resourceMilliseconds", resourceStart);
                const bool substituted = resources.Report.State == Status::Success &&
                    analysis.Get(L"displayComplete").AsBool(false) && !analysis.Get(L"localizationComplete").AsBool(true);
                analysis.Set(L"resourceState", knjson::Value(substituted ? L"Fallback" : StatusName(resources.Report.State)));
                analysis.Set(L"resourceReason", knjson::Value(substituted ? L"ProviderDisplayFallback" : resources.Report.Collected.StopReason));
                if (WfpTerminalRead(resources.Report.State))
                {
                    budget.Stop(resources.Report.State, resources.Report.Collected.StopReason.c_str());
                }
            }
            else
            {
                analysis.Set(L"resourceState", knjson::Value(L"Unavailable"));
                analysis.Set(L"resourceReason", knjson::Value(resourceStatus.Stopped ? L"ResourceKernelLayoutUnavailable" : L"ResourceTargetNotStopped"));
            }
        }
    } while (false);
    if (!restore.Restore())
    {
        budget.Stop(Status::InternalFault, L"BfeContextRestoreFailed");
    }
    if ((reused || translated) && !budget.Stopped && !sameStop())
    {
        records.clear();
        budget.Stop(Status::StaleContext, L"BfeLoaderSnapshotChanged");
    }
    if (!budget.Stopped && budget.Report.Collected.Unknown != 0)
    {
        budget.Stop(Status::Partial, L"BfeTextUnavailable");
    }
    budget.Complete();
    analysis.Set(L"bfeState", knjson::Value(StatusName(budget.Report.State)));
    analysis.Set(L"bfeReason", knjson::Value(budget.Report.Collected.StopReason));
    analysis.Set(L"bfeProfile", profileVerified ? knjson::Value(profileVerified) : knjson::Value());
    analysis.Set(L"bfeProcess", process ? knjson::Value(Hex(process)) : knjson::Value());
    analysis.Set(L"bfePid", process ? knjson::Value(std::to_wstring(pid)) : knjson::Value());
    analysis.Set(L"bfeRecords", knjson::Value(std::to_wstring(records.size())));
    analysis.Set(L"bfeProcessCandidates", knjson::Value(std::to_wstring(candidates)));
    ctx.Out.AddLine(L"[wfp.bfe.discovery] candidates=" + std::to_wstring(candidates));
}
} // namespace

void ScanTargetWfp(Ctx &ctx)
{
    using namespace kncore;
    const auto selection = WfpSelection::Parse(std::span(ctx.Args).subspan(1));
    if (!selection)
    {
        ctx.Out.Fail(Status::InvalidInput, L"[wfp] Unknown collection.");
        return;
    }
    const auto &kinds = selection->Kinds;
    const bool runtimeCallouts = selection->RuntimeCallouts();
    WalkBudget budget;
    budget.MaxNodes = 131072;
    TargetArchitecture architecture;
    if (!BeginCollection(ctx, budget, architecture, L"TargetMemory:WFP-NETIO-fwpkclnt"))
    {
        return;
    }
    CollectorWalk walk;
    CollectionReadGuard setup(ctx.Session, budget);
    knengine::LayoutResolver layout(ctx.Session, setup);
    const auto runtimeStart = std::chrono::steady_clock::now();
    WfpReader read(ctx.Session, architecture, budget);
    uint64_t globalSymbol = 0;
    uint64_t keyRoot = 0;
    std::optional<bool> current;
    do
    {
        for (const auto module : {L"NETIO", L"fwpkclnt", L"nt"})
        {
            const auto identity = layout.Identity(module);
            const auto reason = identity ? VerifyWfpProfile(setup, *identity, module, [&](const wchar_t *symbol)
            {
                return layout.Address(module, symbol);
            }) : L"WfpModuleIdentityUnavailable";
            if (std::wstring_view(reason) != L"Verified")
            {
                if (!budget.Stopped)
                {
                    budget.Stop(Status::Unavailable, reason);
                }
                ctx.Out.AddLine(L"[wfp.profile] " + std::wstring(module) + L": " + reason + L"; " + layout.Diagnostic());
                break;
            }
            const bool matched3501 = Wfp3501(*identity, module);
            if (current && *current != matched3501)
            {
                budget.Stop(Status::Unavailable, L"MixedWfpProfiles");
                break;
            }
            current = matched3501;
            if (std::wstring_view(module) == L"NETIO")
            {
                globalSymbol = identity->Base + WfpRootRva(module, matched3501);
            }
            if (std::wstring_view(module) == L"fwpkclnt")
            {
                keyRoot = identity->Base + WfpRootRva(module, matched3501);
            }
        }
        if (budget.Stopped)
        {
            break;
        }
        budget.Report.LayoutProfile = current.value_or(false) ? build3501::Wfp : WfpProfileId;
        budget.Report.Limitations.Push(knjson::Value(L"Filters/callouts are runtime inventory enriched from the target BFE service, not an effective packet verdict. BFE-only filters are counted separately. Provider context remains an opaque target pointer."));
        budget.Report.Limitations.Push(knjson::Value(L"BFE enrichment requires resident user pages in a unique svchost.exe hosting the verified bfe.dll. Indirect strings use target mapped PE/MUI resources with matching checksums; missing pages or mappings retain the original reference. No host localization or target page-in is performed. Absent and empty descriptions are distinct."));
        budget.Report.Limitations.Push(knjson::Value(L"Callout layer is reported only for a present runtime policy entry; registration-only slots can contain an unassigned zero layer. Condition values are bounded to 4096 bytes, 1024 conditions per filter."));
        const auto global = read.Integer(globalSymbol, 8);
        const auto roots = global ? read.Bytes(*global + 0x178, 0x30) : std::nullopt;
        const auto keyRoots = read.Bytes(keyRoot + 0x38, 0x10);
        if (!roots || !keyRoots)
        {
            break;
        }
        const auto layerCount = static_cast<uint32_t>(WfpInteger(*roots, 8, 2));
        const auto hash = WfpInteger(*roots, 0x10, 8);
        const auto nameSpace = static_cast<uint32_t>(WfpInteger(*roots, 0x18, 4));
        const auto capacity = static_cast<uint32_t>(WfpInteger(*roots, 0x20, 4));
        const auto table = WfpInteger(*roots, 0x28, 8);
        const auto keyCapacity = static_cast<uint32_t>(WfpInteger(*keyRoots, 0, 4));
        const auto keyTable = WfpInteger(*keyRoots, 8, 8);
        if (layerCount == 0 || layerCount > 4096)
        {
            budget.Stop(Status::Partial, L"WfpInvalidLayerCount");
            break;
        }
        std::map<uint32_t, WfpCallout> callouts;
        const bool calloutsComplete = !runtimeCallouts || ReadWfpCallouts(read, table, capacity, keyTable, keyCapacity, layerCount, callouts);
        if (kinds.contains(L"callouts"))
        {
            for (const auto &[id, callout] : callouts)
            {
                auto row = knjson::Value::MakeObject();
                row.Set(L"kind", knjson::Value(L"callouts"));
                row.Set(L"source", knjson::Value(L"DebugTargetRuntime"));
                row.Set(L"nameState", knjson::Value(L"NotInRuntimeSchema"));
                row.Set(L"address", knjson::Value(Hex(table + uint64_t(id) * 0x60)));
                WfpSetCalloutFields(row, callout);
                row.Set(L"flags", knjson::Value(Hex(callout.Flags)));
                row.Set(L"registrationFlags", knjson::Value(Hex(callout.KeyFlags)));
                row.Set(L"layerIdRaw", knjson::Value(std::to_wstring(callout.Layer)));
                row.Set(L"layerId", callout.Added ? knjson::Value(std::to_wstring(callout.Layer)) : knjson::Value());
                row.Set(L"layerName", callout.Added ? knjson::Value(WfpLayerName(callout.Layer)) : knjson::Value(L"NotAssigned"));
                if (!read.Retain(row, false))
                {
                    break;
                }
                EmitRow(ctx, budget, row, 0);
                ++budget.Report.Collected.Decoded;
            }
        }
        uint64_t physicalNodes = 0;
        uint64_t otherNodes = 0;
        uint64_t filters = 0;
        if (calloutsComplete && kinds.contains(L"filters"))
        {
            WalkWfpFilters(read, hash, nameSpace, layerCount, [&](const WfpHashEntry &entry)
            {
                knjson::Value row;
                const auto ok = ReadWfpFilter(read, entry, callouts, row);
                if (!row.IsNull() && read.Retain(row, false))
                {
                    EmitRow(ctx, budget, row, 0);
                    ++filters;
                    ++budget.Report.Collected.Decoded;
                }
                return ok && !budget.Stopped;
            }, physicalNodes, otherNodes);
        }
        auto analysis = knjson::Value::MakeObject();
        RecordWfpTime(analysis, L"runtimeMilliseconds", runtimeStart);
        analysis.Set(L"scope", knjson::Value(L"DebugTargetRuntime"));
        analysis.Set(L"filterCount", kinds.contains(L"filters") ? knjson::Value(std::to_wstring(filters)) : knjson::Value());
        analysis.Set(L"layerCount", knjson::Value(std::to_wstring(layerCount)));
        analysis.Set(L"calloutCount", !runtimeCallouts ? knjson::Value() : knjson::Value(std::to_wstring(callouts.size())));
        analysis.Set(L"calloutCapacity", knjson::Value(std::to_wstring(capacity)));
        analysis.Set(L"hashNodes", knjson::Value(std::to_wstring(physicalNodes)));
        analysis.Set(L"otherNamespaceNodes", knjson::Value(std::to_wstring(otherNodes)));
        analysis.Set(L"filterNamespace", knjson::Value(std::to_wstring(nameSpace)));
        ctx.Out.AddLine(L"[wfp.runtime] filters=" + (kinds.contains(L"filters") ? std::to_wstring(filters) : L"not-requested") + L" callouts=" + (!runtimeCallouts ? L"not-requested" : std::to_wstring(callouts.size())) +
                        L" hashNodes=" + std::to_wstring(physicalNodes) + L" otherNamespaces=" + std::to_wstring(otherNodes));
        if (!budget.Stopped)
        {
            const auto finalGlobal = read.Integer(globalSymbol, 8);
            const auto finalRoots = read.Bytes(*global + 0x178, 0x30);
            const auto finalKeys = read.Bytes(keyRoot + 0x38, 0x10);
            if (!finalGlobal || finalGlobal != global || !finalRoots || *finalRoots != *roots || !finalKeys || *finalKeys != *keyRoots)
            {
                if (!budget.Stopped)
                {
                    budget.Stop(Status::Partial, L"WfpRootsChangedDuringRead");
                }
            }
        }
        if (!budget.Stopped)
        {
            WalkBudget bfeBudget;
            bfeBudget.Cancelled = budget.Cancelled;
            bfeBudget.MaxNodes = 65536;
            std::vector<BfeRecord> records;
            CollectBfeMetadata(ctx, architecture, bfeBudget, records, analysis, *selection, budget.Report.Rows, current.value_or(false));
            const bool complete = bfeBudget.Report.Collected.Complete;
            budget.Report.Collected.Expected += bfeBudget.Report.Collected.Expected;
            budget.Report.Collected.Visited += bfeBudget.Report.Collected.Visited;
            budget.Report.Collected.Read += bfeBudget.Report.Collected.Read;
            budget.Report.Collected.Decoded += bfeBudget.Report.Collected.Decoded;
            budget.Report.Collected.Unknown += bfeBudget.Report.Collected.Unknown;
            budget.Report.Collected.Unreadable += bfeBudget.Report.Collected.Unreadable;
            if (!analysis.Get(L"bfeProfile").IsNull())
            {
                budget.Report.LayoutProfile += L";" + analysis.Get(L"bfeProfile").AsString(L"");
            }
            auto enriched = knjson::Value::MakeArray();
            uint64_t matched = 0;
            uint64_t managementFilters = 0;
            uint64_t matchedFilters = 0;
            bool mismatch = false;
            read.RowUnits = 0;
            for (auto row : budget.Report.Rows.Items())
            {
                mismatch = !EnrichBfeRow(row, records, complete) || mismatch;
                if (row.Get(L"managementState").AsString(L"") == L"Matched")
                {
                    ++matched;
                    matchedFilters += row.Get(L"kind").AsString(L"") == L"filters";
                }
                if (read.Retain(row, false))
                {
                    enriched.Push(row);
                }
            }
            for (const auto &record : records)
            {
                managementFilters += record.Type == 5;
                if (record.Type <= 3 && kinds.contains(record.Row.Get(L"kind").AsString(L"")))
                {
                    auto row = record.Row;
                    if (record.Type == 2)
                    {
                        BfeJoinReference(row, records, 0, L"providerKey", L"provider", complete);
                    }
                    if (read.Retain(row, false))
                    {
                        enriched.Push(row);
                    }
                }
            }
            budget.Report.Rows = enriched;
            analysis.Set(L"bfeMatchedRows", knjson::Value(std::to_wstring(matched)));
            analysis.Set(L"bfeFilterCount", !selection->NeedsTable(5) ? knjson::Value() : knjson::Value(std::to_wstring(managementFilters)));
            analysis.Set(L"bfeFiltersWithoutRuntimeMatch", kinds.contains(L"filters") && complete ?
                         knjson::Value(std::to_wstring(managementFilters - matchedFilters)) : knjson::Value());
            if (!complete || mismatch)
            {
                const auto state = bfeBudget.Report.State;
                budget.Stop(WfpTerminalRead(state) ? state : Status::Partial,
                            mismatch ? L"BfeRuntimeIdentityMismatch" : L"BfeMetadataIncomplete");
            }
            const auto &coverage = budget.Report.Collected;
            const bool inventoried = !budget.Stopped && coverage.Unknown == 0 && coverage.Unreadable == 0 &&
                coverage.Visited == coverage.Expected && coverage.Read == coverage.Visited;
            analysis.Set(L"inventoryComplete", knjson::Value(inventoried));
            const auto resourceState = analysis.Get(L"resourceState").AsString(L"");
            const bool profiled = !analysis.Get(L"resourceProfileResolved").IsNull();
            if (profiled)
            {
                budget.Report.Limitations.Push(knjson::Value(L"GuestMuiProfile uses 5013 and 5014 from the captured 28000.3501 "
                    L"ko-KR polstore.dll pair. The target mapping was unavailable. File hashes and lookup states are retained."));
                ctx.Out.AddLine(L"[wfp.resources] target=" + analysis.Get(L"resourceTargetResolved").AsString(L"0") +
                                L" guestMuiProfile=" + analysis.Get(L"resourceProfileResolved").AsString(L"0"));
            }
            if (analysis.Get(L"resourceFallbacks").AsString(L"0") != L"0")
            {
                budget.Report.Limitations.Push(knjson::Value(profiled ?
                    L"SdkProviderKey identifies the app isolation provider for the empty BFE slot. The raw reference is retained." :
                    L"Provider display uses verified SDK or target identities where native strings are unavailable. "
                    L"TargetProviderIdentity is a generated description. Raw references and errors are retained."));
            }
            if (!budget.Stopped && (!analysis.Get(L"displayComplete").AsBool(false) ||
                                    (resourceState != L"Success" && resourceState != L"Fallback")))
            {
                budget.Stop(Status::Partial, L"BfeResourceUnavailable");
                budget.Report.Limitations.Push(knjson::Value(L"Unresolved display resources retain their raw references. "
                    L"SdkProviderKey and TargetServiceName are provider labels, not localized resource strings."));
            }
            ctx.Out.AddLine(L"[wfp.bfe] records=" + std::to_wstring(records.size()) + L" matched=" + std::to_wstring(matched) +
                            L" state=" + StatusName(bfeBudget.Report.State) + L" reason=" + bfeBudget.Report.Collected.StopReason);
            ctx.Out.AddLine(L"[wfp.resources] providerLabels=" + analysis.Get(L"providerFallbackLabels").AsString(L"0") +
                            L" inventoryComplete=" + (inventoried ? L"true" : L"false"));
            ctx.Out.AddLine(L"[wfp.resources] resolved=" + analysis.Get(L"resourceResolved").AsString(L"0") +
                            L" unresolved=" + analysis.Get(L"resourceUnresolved").AsString(L"Unknown") +
                            L" fallbacks=" + analysis.Get(L"resourceFallbacks").AsString(L"0") +
                            L" state=" + analysis.Get(L"resourceState").AsString(L"Unavailable"));
        }
        budget.Report.Analysis = analysis;
        size_t displayed = 0;
        for (const auto &row : budget.Report.Rows.Items())
        {
            if (++displayed > 20)
            {
                break;
            }
            ctx.Out.AddLine(row.Write());
        }
    } while (false);
    FinishCollection(ctx, budget);
}
} // namespace kncmd
