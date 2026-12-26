#pragma once

#include "BfeRegression.h"
#include "../core/BfeResources.h"

namespace knself
{
inline std::vector<unsigned char> ResourcePeFixture(bool mui = true, bool terminatedString = false, uint32_t stringId = 1209)
{
    std::vector<unsigned char> bytes(4096);
    const auto put = [&](size_t offset, uint64_t value, size_t size)
    {
        for (size_t i = 0; i < size; ++i)
        {
            bytes[offset + i] = static_cast<unsigned char>(value >> (i * 8));
        }
    };
    const auto wide = [&](size_t offset, const std::wstring &text)
    {
        for (size_t i = 0; i < text.size(); ++i)
        {
            put(offset + i * 2, text[i], 2);
        }
    };
    put(0, IMAGE_DOS_SIGNATURE, 2);
    put(0x3c, 0x80, 4);
    put(0x80, IMAGE_NT_SIGNATURE, 4);
    put(0x84, IMAGE_FILE_MACHINE_AMD64, 2);
    put(0x86, 1, 2);
    put(0x94, 0xf0, 2);
    put(0x98, IMAGE_NT_OPTIONAL_HDR64_MAGIC, 2);
    put(0x98 + 56, 0x3000, 4);
    put(0x98 + 60, 0x400, 4);
    put(0x98 + 108, 16, 4);
    put(0x98 + 112 + 16, 0x2000, 4);
    put(0x98 + 112 + 20, 0x800, 4);
    put(0x188 + 8, 0x800, 4);
    put(0x188 + 12, 0x2000, 4);
    put(0x188 + 16, 0x800, 4);
    put(0x188 + 20, 0x400, 4);
    put(0x400 + 12, 1, 2);
    put(0x400 + 14, mui ? 1 : 0, 2);
    put(0x410, 0x80000100, 4);
    put(0x414, 0x80000030, 4);
    put(0x418, 6, 4);
    put(0x41c, 0x80000050, 4);
    for (const auto offset : {0x430u, 0x450u, 0x470u, 0x490u})
    {
        put(offset + 14, 1, 2);
    }
    put(0x440, 1, 4);
    put(0x444, 0x80000070, 4);
    put(0x460, stringId / 16 + 1, 4);
    put(0x464, 0x80000090, 4);
    put(0x480, 0x409, 4);
    put(0x484, 0xb0, 4);
    put(0x4a0, 0x412, 4);
    put(0x4a4, 0xc0, 4);
    put(0x4b0, 0x2200, 4);
    put(0x4b4, 0xb0, 4);
    put(0x4c0, 0x2400, 4);
    put(0x500, 3, 2);
    wide(0x502, L"MUI");
    put(0x600, 0xfecdfecd, 4);
    put(0x604, 0xb0, 4);
    put(0x608, 0x10000, 4);
    put(0x610, mui ? 0x12 : 0x11, 4);
    for (size_t i = 0; i < 32; ++i)
    {
        bytes[0x61c + i] = static_cast<unsigned char>(i + 1);
    }
    put(mui ? 0x674 : 0x67c, 0xa0, 4);
    put(mui ? 0x678 : 0x680, 12, 4);
    wide(0x6a0, mui ? L"ko-KR" : L"en-US");
    std::wstring text = L"Target \ud55c\uad6d\uc5b4 " + std::wstring{wchar_t(0xd83d), wchar_t(0xde00)};
    if (terminatedString)
    {
        text += wchar_t(0);
    }
    size_t cursor = 0x800;
    for (unsigned slot = 0; slot < 16; ++slot)
    {
        put(cursor, slot == stringId % 16 ? text.size() : 0, 2);
        cursor += 2;
        if (slot == stringId % 16)
        {
            wide(cursor, text);
            cursor += text.size() * 2;
        }
    }
    put(0x4c4, cursor - 0x800, 4);
    return bytes;
}

inline kncore::ResourceLayout ResourceLayoutFixture()
{
    kncore::ResourceLayout layout;
    const auto field = [&](const wchar_t *name, uint32_t offset, uint32_t size, int bit = -1, uint32_t width = 0)
    {
        kncore::FieldInfo info;
        info.Offset = offset;
        info.Size = size;
        info.Kind = kncore::FieldKind::Unsigned;
        if (bit >= 0)
        {
            info.BitOffset = static_cast<uint32_t>(bit);
            info.BitWidth = width;
        }
        layout.Add(name, info, size, bit >= 0);
    };
    field(L"control", 0, 8);
    field(L"pteBase", 8, 8);
    field(L"next", 16, 8);
    field(L"sectorHigh", 0x20, 4, 6, 10);
    field(L"tail", 0x20, 4, 20, 12);
    field(L"sector", 0x24, 4);
    field(L"sectors", 0x28, 4);
    field(L"ptes", 0x2c, 4);
    field(L"unusedPtes", 0x34, 4);
    field(L"image", 0x38, 4, 5, 1);
    field(L"valid", 0, 8, 0, 1);
    field(L"hardwarePfn", 0, 8, 12, 40);
    field(L"transitionPfn", 0, 8, 12, 40);
    field(L"transition", 0, 8, 11, 1);
    field(L"prototype", 0, 8, 10, 1);
    field(L"root", 0x80, 8);
    field(L"left", 0, 8);
    field(L"right", 8, 8);
    field(L"start", 0x18, 4);
    field(L"startHigh", 0x20, 1);
    field(L"private", 0x30, 4, 19, 1);
    field(L"subsection", 0x50, 8);
    field(L"filePointer", 0x40, 8);
    field(L"refCount", 0, 8, 0, 4);
    field(L"fileName", 0x58, 16);
    return layout;
}

template <typename Check> void RunResourceRegression(Check check)
{
    using namespace kncore;
    {
        BfeRecord provider;
        provider.Key = L"{3CC2631F-2D5D-43A0-B174-614837D863A1}";
        auto resource = knjson::Value::MakeObject();
        resource.Set(L"state", knjson::Value(L"ResourceStringEmptyOrAbsent"));
        provider.Row.Set(L"name", knjson::Value(L"@bfe.dll,-1217"));
        provider.Row.Set(L"nameRaw", knjson::Value(L"@bfe.dll,-1217"));
        provider.Row.Set(L"nameState", knjson::Value(L"IndirectResource"));
        provider.Row.Set(L"nameResource", resource);
        auto other = provider;
        other.Key = L"Other";
        check(!BfeProviderLabel(other) && BfeProviderLabel(provider) &&
              provider.Row.Get(L"nameState").AsString(L"") == L"SdkProviderKey" &&
              provider.Row.Get(L"nameRaw").AsString(L"") == L"@bfe.dll,-1217" &&
              provider.Row.Get(L"nameResource").Get(L"state").AsString(L"") == L"ResourceStringEmptyOrAbsent",
              "resource.sdk-label-requires-matching-provider-and-keeps-gap");
        resource.Set(L"state", knjson::Value(L"ResourceDiscoveryIncomplete"));
        other.Row.Set(L"nameResource", resource);
        other.Row.Set(L"serviceNameState", knjson::Value(L"Present"));
        other.Row.Set(L"serviceName", knjson::Value(L"Service"));
        check(BfeProviderLabel(other) && other.Row.Get(L"name").AsString(L"") == L"Service" &&
              other.Row.Get(L"nameState").AsString(L"") == L"TargetServiceName",
              "resource.service-label-has-distinct-provenance");
        check(!CompleteBfeProviderDisplay(other) && !CompleteBfeProviderDisplay(provider),
              "resource.label-alone-never-completes-localization-gap");
        {
            auto app = provider;
            app.Row.Set(L"key", knjson::Value(app.Key));
            app.Row.Set(L"serviceNameState", knjson::Value(L"Present"));
            app.Row.Set(L"serviceName", knjson::Value(L"mpssvc"));
            app.Row.Set(L"descriptionRaw", knjson::Value(L"@bfe.dll,-1224"));
            auto evidence = app.Row.Get(L"nameResource");
            evidence.Set(L"source", knjson::Value(L"TargetSectionPhysical"));
            evidence.Set(L"storedUnits", knjson::Value(L"0"));
            evidence.Set(L"file", knjson::Value(L"target/bfe.dll.mui"));
            app.Row.Set(L"nameResource", evidence);
            auto description = knjson::Value::MakeObject();
            description.Set(L"state", knjson::Value(L"Resolved"));
            description.Set(L"file", knjson::Value(L"target/bfe.dll.mui"));
            app.Row.Set(L"descriptionResource", description);
            check(CompleteBfeProviderDisplay(app), "resource.empty-slot-matches-same-mui-description-and-sdk-key");
            for (const bool reversed : {false, true})
            {
                auto collision = app;
                collision.Type = 2;
                BfeDisplayCoverage coverage;
                coverage.Include(reversed ? collision : app);
                coverage.Include(reversed ? app : collision);
                check(coverage.Substituted.empty() && coverage.Missing.contains(L"@bfe.dll,-1217"),
                      "resource.shared-reference-requires-every-displayed-occurrence");
            }
            evidence.Set(L"storedUnits", knjson::Value(L"1"));
            app.Row.Set(L"nameResource", evidence);
            check(!CompleteBfeProviderDisplay(app), "resource.nonempty-data-never-becomes-zero-length-evidence");
        }
        for (unsigned variant = 0; variant < 11; ++variant)
        {
            auto policy = BfeRecord();
            if (variant == 6)
            {
                policy.Type = 2;
            }
            policy.Key = variant == 1 ? L"unknown" : L"{AA6A7D87-7F8F-4D2A-BE53-FDA555CD5FE3}";
            policy.Row.Set(L"key", knjson::Value(policy.Key));
            policy.Row.Set(L"serviceNameState", knjson::Value(L"Present"));
            policy.Row.Set(L"serviceName", knjson::Value(variant == 2 ? L"other" : L"Policyagent"));
            policy.Row.Set(L"name", knjson::Value(L"@polstore.dll,-5013"));
            policy.Row.Set(L"nameState", knjson::Value(L"IndirectResource"));
            policy.Row.Set(L"description", knjson::Value(variant == 3 ? L"@polstore.dll,-5015" : L"@polstore.dll,-5014"));
            policy.Row.Set(L"descriptionState", knjson::Value(L"IndirectResource"));
            auto analysis = knjson::Value::MakeObject();
            ByteFixture memory;
            const TargetArchitecture arch{0x8664, 8, 48, {}};
            WalkBudget budget;
            budget.Cancelled = [variant]()
            {
                return variant == 4;
            };
            ResourceMemory target(memory, arch, budget);
            std::vector<BfeRecord> records{policy};
            if (variant == 5)
            {
                records.emplace_back();
                records.back().Type = 3;
                records.back().Row.Set(L"name", knjson::Value(L"@polstore.dll,-5014"));
            }
            const auto layout = ResourceLayoutFixture();
            constexpr uint64_t first = 0xffff800000040000;
            const std::vector<uint64_t> hosts{first, first + 0x1000, first + 0x2000};
            for (const auto host : hosts)
            {
                memory.Put(host + 0x80, 0);
            }
            if (variant >= 8)
            {
                // A readable root pointing to an unreadable VAD is not a negative search.
                memory.Put(hosts[variant - 8] + 0x80, first + 0x8000);
            }
            ResolveBfeResources(target, layout, hosts, records, analysis, nullptr, variant == 7 || variant == 10 ? 0 : 2);
            const auto &row = records.front().Row;
            if (variant >= 8)
            {
                check(budget.Report.State == Status::Partial && !analysis.Get(L"displayComplete").AsBool(true) &&
                      analysis.Get(L"resourceFallbacks").AsString(L"") == L"0" &&
                      analysis.Get(L"resourceFallbackStop").AsString(L"") == L"MappingScanIncomplete" &&
                      row.Get(L"descriptionState").AsString(L"") == L"IndirectResource",
                      "resource.unreadable-catalog-cannot-certify-policy-display");
            }
            else if (variant == 0 || variant == 7)
            {
                check(analysis.Get(L"resourceProcessesScanned").AsString(L"") == (variant == 7 ? L"3" : L"2") &&
                      analysis.Get(L"resourceFallbackStop").AsString(L"") ==
                          (variant == 7 ? L"EndOfCandidates" : L"PolicyServiceHostsChecked") &&
                      analysis.Get(L"resourceCatalogComplete").AsBool(false) == (variant == 7),
                      "resource.no-loader-evidence-requires-full-fallback-search");
                check(!budget.Stopped && analysis.Get(L"displayComplete").AsBool(false) &&
                      !analysis.Get(L"localizationComplete").AsBool(true) &&
                      analysis.Get(L"resourceFallbacks").AsString(L"") == L"2" &&
                      analysis.Get(L"resourceResolved").AsString(L"") == L"0" &&
                      row.Get(L"descriptionRaw").AsString(L"") == L"@polstore.dll,-5014" &&
                      row.Get(L"descriptionState").AsString(L"") == L"TargetProviderIdentity" &&
                      row.Get(L"description").AsString(L"").find(policy.Key) != std::wstring::npos,
                      "resource.policy-display-retains-distinct-translation-and-identity-evidence");
                auto changed = policy;
                changed.Row = row;
                changed.Row.Set(L"descriptionState", knjson::Value(L"IndirectResource"));
                auto failed = row.Get(L"descriptionResource");
                failed.Set(L"state", knjson::Value(L"ResourceMuiMismatchOrUnavailable"));
                changed.Row.Set(L"descriptionResource", failed);
                check(!CompleteBfeProviderDisplay(changed), "resource.provider-cannot-mask-mismatched-mui");
            }
            else
            {
                check(budget.Report.State == (variant == 4 ? Status::Cancelled : Status::Partial) &&
                      !analysis.Get(L"displayComplete").AsBool(true) &&
                      (variant == 4 || analysis.Get(L"resourceProcessesScanned").AsString(L"") == L"3"),
                      "resource.provider-mismatch-cancellation-or-shared-gap-rejected");
            }
        }
        BfeRecord filter;
        filter.Type = 5;
        filter.Id = 101;
        filter.Row.Set(L"providerKey", knjson::Value(provider.Key));
        filter.Row.Set(L"subLayer", knjson::Value(L"S"));
        BfeRecord sublayer;
        sublayer.Type = 2;
        sublayer.Key = L"S";
        sublayer.Row.Set(L"providerKey", knjson::Value(other.Key));
        BfeRecord callout;
        callout.Type = 4;
        callout.Id = 202;
        callout.Row.Set(L"providerKey", knjson::Value(other.Key));
        BfeRecord layer;
        layer.Type = 3;
        const std::vector<BfeRecord> records{filter, provider, sublayer, other, callout, layer};
        auto runtime = knjson::Value::MakeArray();
        auto row = knjson::Value::MakeObject();
        row.Set(L"kind", knjson::Value(L"filters"));
        row.Set(L"filterId", knjson::Value(L"101"));
        runtime.Push(row);
        row.Set(L"kind", knjson::Value(L"callouts"));
        row.Set(L"calloutId", knjson::Value(L"202"));
        runtime.Push(row);
        const std::array<std::wstring, 5> names{L"filters", L"callouts", L"providers", L"sublayers", L"layers"};
        for (unsigned mask = 0; mask < 32; ++mask)
        {
            std::vector<std::wstring> args;
            for (unsigned i = 0; i < names.size(); ++i)
            {
                if ((mask & (1u << i)) != 0)
                {
                    args.push_back(names[i]);
                }
            }
            const auto selection = WfpSelection::Parse(args);
            if (!selection)
            {
                check(false, "resource.all-valid-selection-sets-parse");
                continue;
            }
            const BfeResourceScope scope(*selection, runtime, records);
            const unsigned requested = mask ? mask : 1u;
            check(scope.Includes(provider) == ((requested & 5) != 0) && scope.Includes(other) == ((requested & 14) != 0) &&
                  scope.Includes(filter) == ((requested & 1) != 0) && scope.Includes(callout) == ((requested & 2) != 0) &&
                  scope.Includes(sublayer) == ((requested & 9) != 0) && scope.Includes(layer) == ((requested & 16) != 0),
                  "resource.only-published-rows-and-joins-contribute-gaps");
        }
    }
    const auto parsed = ParseIndirectResource(L"@BFE.dll,-1209;v2");
    check(parsed && parsed->Module == L"bfe.dll" && parsed->Id == 1209, "resource.indirect-id-and-version");
    for (const auto text : {L"@bfe.dll,0", L"@bfe.dll,-65536", L"@../bfe.dll,-1", L"@C:\\bfe.dll,-1", L"@bfe.dll,-0",
                            L"@{package?name}", L"@bfe.dll,-12x", L"@bfe.dll,-12;v", L"@bfe.dll,-184467440737095516160"})
    {
        check(!ParseIndirectResource(text), "resource.unsupported-reference-not-reinterpreted");
    }
    {
        const auto bytes = ResourcePeFixture();
        SpanReader reader(bytes);
        PeResources resources(reader);
        uint32_t language = 0;
        check(resources.Initialize(), "resource.pe-file-rva-to-raw-offset");
        const auto mui = resources.Mui();
        const auto value = resources.String(1209, language);
        check(mui && mui->Type == 0x12 && mui->Language == L"ko-KR" && language == 0x412 && value && ValidUtf16(*value) &&
              value->find(L"\ud55c\uad6d\uc5b4") != std::wstring::npos, "resource.target-language-and-utf16-pair");
        check(!resources.String(5013, language) && resources.Error == L"ResourceNotFound", "resource.missing-block-is-not-a-string");
        uint16_t storedUnits = 42;
        check(!resources.String(1208, language, &storedUnits) && storedUnits == 0 && resources.Error == L"ResourceStringEmptyOrAbsent",
              "resource.empty-slot-does-not-erase-reference");
    }
    {
        auto bytes = ResourcePeFixture(true, true);
        SpanReader reader(bytes);
        PeResources resources(reader);
        uint32_t language = 0;
        check(resources.Initialize() && resources.String(1209, language) &&
              resources.String(1209, language)->find(wchar_t(0)) == std::wstring::npos,
              "resource.optional-trailing-nul-is-display-terminator");
        bytes[0x814] = 0;
        bytes[0x815] = 0;
        check(!resources.String(1209, language) && resources.Error == L"ResourceStringInvalidUtf16",
              "resource.embedded-nul-is-not-silently-truncated");
    }
    for (unsigned mutation = 0; mutation < 6; ++mutation)
    {
        auto bytes = ResourcePeFixture();
        if (mutation == 0)
        {
            bytes[0x464] = 0;
        }
        else if (mutation == 1)
        {
            bytes[0x49e] = 2;
            std::memcpy(bytes.data() + 0x4a8, bytes.data() + 0x4a0, 8);
        }
        else if (mutation == 2)
        {
            bytes[0x812] = 0xff;
            bytes[0x813] = 0xff;
        }
        else if (mutation == 3)
        {
            bytes[0x814] = 0;
            bytes[0x815] = 0xdc;
        }
        else if (mutation == 4)
        {
            bytes[0x4c3] = 0x80;
        }
        else
        {
            bytes.resize(0x820);
        }
        SpanReader reader(bytes);
        PeResources resources(reader);
        uint32_t language = 0;
        check(!resources.Initialize() || !resources.String(1209, language), "resource.rejects-cycle-duplicate-truncation-and-invalid-text");
    }
    constexpr uint64_t subsection = 0xffff800000010000, control = 0xffff800000020000, ptes = 0xffff800000030000;
    const TargetArchitecture architecture{0x8664, 8, 48, {}};
    const auto layout = ResourceLayoutFixture();
    {
        constexpr uint64_t host = 0xffff800000007000;
        check(RetiredServiceHost(1, 2, 0, 0, 0), "resource.service-map-accepts-corroborated-retirement");
        check(!RetiredServiceHost(1, {}, 0, 0, 0) && !RetiredServiceHost(1, 2, {}, 0, 0) &&
              !RetiredServiceHost(1, 2, 0, {}, 0) && !RetiredServiceHost(1, 2, 0, 0, {}),
              "resource.service-map-rejects-missing-retirement-evidence");
        check(!RetiredServiceHost(0, 2, 0, 0, 0) && !RetiredServiceHost(3, 2, 0, 0, 0) &&
              !RetiredServiceHost(1, UINT64_MAX, 0, 0, 0) && !RetiredServiceHost(1, 2, 1, 0, 0) &&
              !RetiredServiceHost(1, 2, 0, host, 0) && !RetiredServiceHost(1, 2, 0, 0, host),
              "resource.service-map-rejects-live-host-or-invalid-exit-time");
        std::vector<ResourceMapping> files{
            {host, 0x10000, 0, 0, 0, {}, L"svchost.exe"},
            {host, 0x20000, 0, 0, 0, {}, L"ntdll.dll"}};
        const auto negative = CheckServiceMappings(files, true, host, 0);
        check(negative && negative->Complete && !negative->Store && !negative->Service,
              "resource.service-map-excludes-an-unrelated-host");
        check(!CheckServiceMappings(files, false, host, 0) && !CheckServiceMappings(files, true, host + 8, 0) &&
              !CheckServiceMappings(files, true, host, 0x30000) && !CheckServiceMappings({}, true, host, 0) &&
              !CheckServiceMappings(std::span(files).first(1), true, host, 0),
              "resource.service-map-requires-complete-inventory-and-same-host");
        files.push_back({host, 0x30000, 0, 0, 0, {}, L"bfe.dll"});
        check(!CheckServiceMappings(files, true, host, 0) && !CheckServiceMappings(files, true, host, 0x40000) &&
              CheckServiceMappings(files, true, host, 0x30000).has_value(),
              "resource.service-map-cannot-select-an-unverified-bfe");
        files.push_back({host, 0x40000, 0, 0, 0, {}, L"ipsecsvc.dll"});
        files.push_back({host, 0x50000, 0, 0, 0, {}, L"polstore.dll.mui"});
        const auto policy = CheckServiceMappings(files, true, host, 0x30000);
        check(policy && policy->Service && policy->Store, "resource.service-map-retains-service-and-mui-mappings");
        files.push_back(files[2]);
        check(!CheckServiceMappings(files, true, host, 0x30000), "resource.service-map-rejects-duplicate-bfe");
    }
    const auto fileMemory = [&]()
    {
        ByteFixture memory;
        memory.Text(subsection, {}, 0x38);
        memory.Text(control, {}, 0x40);
        memory.Put(subsection, control);
        memory.Put(subsection + 8, ptes);
        memory.Put(subsection + 0x28, 2, 4);
        memory.Put(subsection + 0x2c, 2, 4);
        memory.Put(ptes, 0x10001);
        memory.Put(ptes + 8, 0x20800);
        memory.Text(0x10000, {}, 4096);
        memory.Text(0x20000, {}, 4096);
        memory.Put(0x10ffc, 0x44332211, 4);
        memory.Put(0x20000, 0x88776655, 4);
        return memory;
    };
    const ResourceMapping mapping{0, 0, subsection, control, 0, L"\\Windows\\System32\\fixture.dll.mui", L"fixture.dll.mui"};
    {
        auto memory = fileMemory();
        WalkBudget budget;
        ResourceMemory target(memory, architecture, budget);
        SectionFileReader file(target, layout);
        std::array<unsigned char, 8> bytes = {};
        check(file.Initialize(mapping) && file.Size() == 8192 && file.Read(4092, bytes) &&
              WfpInteger(bytes, 0, 8) == 0x8877665544332211ULL, "resource.valid-and-standby-pages-cross-boundary");
        const auto reads = memory.Reads;
        check(file.Read(4092, bytes) && memory.Reads == reads, "resource.section-pages-cached-within-collection");
        check(!file.Read(file.Size(), bytes) && !file.Error.empty() && file.Read(4092, bytes) && file.Error.empty(),
              "resource.successful-read-clears-earlier-failure-detail");
        memory.Put(control + 0x38, 0x20, 4);
        memory.Put(subsection + 0x28, 16, 4);
        SectionFileReader image(target, layout);
        check(image.Initialize(mapping) && image.Size() == 8192, "resource.image-sector-unit-differs-from-data-file");
    }
    for (unsigned mutation = 0; mutation < 4; ++mutation)
    {
        auto memory = fileMemory();
        if (mutation == 0)
        {
            memory.Put(ptes + 8, 0x20400);
        }
        else if (mutation == 1)
        {
            memory.Put(subsection + 16, subsection);
        }
        else if (mutation == 2)
        {
            memory.Put(subsection, control + 16);
        }
        else
        {
            memory.Put(subsection + 0x34, 2, 4);
        }
        WalkBudget budget;
        ResourceMemory target(memory, architecture, budget);
        SectionFileReader file(target, layout);
        std::array<unsigned char, 8> bytes = {};
        check(!file.Initialize(mapping) || !file.Read(4092, bytes), "resource.refuses-nonresident-or-inconsistent-section");
    }
    for (const auto state : {Status::Cancelled, Status::StaleContext, Status::InternalFault})
    {
        WfpTerminalReader memory;
        memory.State = state;
        WalkBudget budget;
        ResourceMemory target(memory, architecture, budget);
        SectionFileReader file(target, layout);
        check(!file.Initialize(mapping) && budget.Report.State == state && budget.Stopped && memory.Reads == 1,
              "resource.terminal-read-status-preserved");
    }
    {
        auto memory = fileMemory();
        WalkBudget budget;
        ResourceMemory target(memory, architecture, budget);
        SectionFileReader file(target, layout);
        const bool initialized = file.Initialize(mapping);
        const auto before = memory.Reads;
        memory.BeforeRead = [&]()
        {
            if (memory.Reads == before + 3)
            {
                memory.Put(ptes, 0x30001);
            }
        };
        std::array<unsigned char, 4> bytes = {};
        check(initialized && !file.Read(0, bytes) && file.Error == L"ResourcePageChanged",
              "resource.changed-prototype-pte-rejects-copied-page");
    }
    for (unsigned mutation = 0; mutation < 8; ++mutation)
    {
        ByteFixture memory;
        const auto mapFile = [&](uint64_t sub, uint64_t area, uint64_t pte, uint64_t physical, const std::vector<unsigned char> &bytes)
        {
            memory.Text(sub, {}, 0x38);
            memory.Text(area, {}, 0x40);
            memory.Put(sub, area);
            memory.Put(sub + 8, pte);
            memory.Put(sub + 0x28, 1, 4);
            memory.Put(sub + 0x2c, 1, 4);
            memory.Put(pte, physical | 0x800);
            for (size_t i = 0; i < bytes.size(); ++i)
            {
                memory.Put(physical + i, bytes[i], 1);
            }
        };
        auto base = ResourcePeFixture(false);
        auto mui = ResourcePeFixture(true);
        if (mutation == 1)
        {
            mui[0x61c] ^= 1;
        }
        else if (mutation == 2)
        {
            mui[0x674] = 0xff;
        }
        else if (mutation == 5)
        {
            mui[0x4a0] = 9;
        }
        else if (mutation == 6)
        {
            base[0x40e] = 1;
            base[0x440] = 2;
        }
        else if (mutation == 7)
        {
            base[0x40c] = 0;
            base[0x40e] = 1;
            std::memcpy(base.data() + 0x410, base.data() + 0x418, 8);
        }
        mapFile(subsection, control, ptes, 0x10000, base);
        mapFile(subsection + 0x100, control + 0x100, ptes + 0x100, 0x20000, mui);
        std::vector<ResourceMapping> files{
            {1, 0x100000, subsection, control, 0, L"\\Windows\\System32\\bfe.dll", L"bfe.dll"},
            {1, 0x200000, subsection + 0x100, control + 0x100, 0, L"\\Windows\\System32\\ko-KR\\bfe.dll.mui", L"bfe.dll.mui"}};
        if (mutation == 3)
        {
            files.pop_back();
        }
        else if (mutation == 4)
        {
            files.push_back(files[0]);
        }
        WalkBudget budget;
        ResourceMemory target(memory, architecture, budget);
        BfeResourceResolver resolver(target, layout, files);
        const auto result = resolver.Resolve(L"@bfe.dll,-1209");
        if (mutation == 0)
        {
            auto conflict = mui;
            // Keep all sixteen slots valid, but clear slot 9 in another mapping.
            std::fill(conflict.begin() + 0x800, conflict.end(), static_cast<unsigned char>(0));
            conflict[0x4c4] = 32;
            mapFile(subsection + 0x200, control + 0x200, ptes + 0x200, 0x30000, conflict);
            auto both = files;
            both.push_back({1, 0x300000, subsection + 0x200, control + 0x200, 0, L"other\\bfe.dll.mui", L"bfe.dll.mui"});
            for (unsigned order = 0; order < 2; ++order)
            {
                BfeResourceResolver ambiguous(target, layout, both);
                const auto mixed = ambiguous.Resolve(L"@bfe.dll,-1209");
                check(mixed.Get(L"state").AsString(L"") == L"ResourceLanguageOrValueAmbiguous" && mixed.Get(L"value").IsNull(),
                      "resource.conflicting-empty-and-text-slots-are-ambiguous");
                std::swap(both[1], both[2]);
            }
            const auto empty = resolver.Resolve(L"@bfe.dll,-1208");
            check(empty.Get(L"state").AsString(L"") == L"ResourceStringEmptyOrAbsent" &&
                  empty.Get(L"language").AsString(L"") == L"ko-KR" &&
                  empty.Get(L"storedUnits").AsString(L"") == L"0" && empty.Get(L"value").IsNull(),
                  "resource.empty-mui-slot-has-language-and-length-evidence");
            check(result.Get(L"state").AsString(L"") == L"Resolved" && result.Get(L"language").AsString(L"") == L"ko-KR" &&
                  result.Get(L"value").AsString(L"").starts_with(L"Target "), "resource.matching-target-mui-pair-resolves");
            auto unavailable = knjson::Value::MakeObject();
            unavailable.Set(L"state", knjson::Value(L"ResourceDiscoveryIncomplete"));
            for (const auto conflictState : {L"Resolved", L"ResourceMuiMismatchOrUnavailable", L"ResourcePageUnavailable",
                                             L"ResourceLanguageOrValueAmbiguous", L"ResourceLanguageMismatch"})
            {
                std::map<std::wstring, knjson::Value> resources{
                    {L"@bfe.dll,-1224", result}, {L"@polstore.dll,-5013", unavailable}, {L"@polstore.dll,-5014", unavailable}};
                auto rejected = result;
                rejected.Set(L"state", knjson::Value(conflictState));
                if (std::wstring_view(conflictState).starts_with(L"ResourceLanguage"))
                {
                    resources.emplace(L"@bfe.dll,-1209", rejected);
                }
                else
                {
                    resources.at(L"@polstore.dll,-5014") = rejected;
                }
                const auto prior = resources.at(L"@polstore.dll,-5014").Write();
                check(!ApplyPolicyStoreProfile(resources) &&
                      resources.at(L"@polstore.dll,-5013").Write() == unavailable.Write() &&
                      resources.at(L"@polstore.dll,-5014").Write() == prior,
                      "resource.guest-pair-never-overrides-native-partial-or-conflicting-data");
            }
            const auto reads = memory.Reads;
            check(resolver.Resolve(L"@bfe.dll,-1209").Write() == result.Write() && memory.Reads == reads,
                  "resource.repeated-reference-uses-command-cache");
            constexpr uint64_t process = 0xffff800000040000, vad = 0xffff800000050000;
            constexpr uint64_t object = 0xffff800000060000, buffer = 0xffff800000070000;
            for (size_t i = 0; i < files.size(); ++i)
            {
                const auto delta = i * 0x1000;
                memory.Put(process + delta + 0x80, vad + delta);
                memory.Text(vad + delta, {}, 0x58);
                memory.Put(vad + delta + 0x18, 0x100 + i, 4);
                memory.Put(vad + delta + 0x50, files[i].Subsection);
                memory.Put(files[i].ControlArea + 0x40, (object + delta) | 3);
                memory.Text(object + delta + 0x58, {}, 16);
                memory.Put(object + delta + 0x58, files[i].Path.size() * 2, 2);
                memory.Put(object + delta + 0x5a, files[i].Path.size() * 2 + 2, 2);
                memory.Put(object + delta + 0x60, buffer + delta);
                for (size_t j = 0; j < files[i].Path.size(); ++j)
                {
                    memory.Put(buffer + delta + j * 2, files[i].Path[j], 2);
                }
            }
            for (unsigned variant = 0; variant < 3; ++variant)
            {
                auto targetBytes = memory;
                if (variant != 0)
                {
                    targetBytes.Put(process + 0x1080, 0);
                }
                if (variant == 1)
                {
                    targetBytes.Put(vad + 8, vad + 0x2000);
                }
                WalkBudget resolutionBudget;
                ResourceMemory resolutionMemory(targetBytes, architecture, resolutionBudget);
                BfeRecord record;
                record.Type = 0;
                record.Key = L"fixture-provider";
                record.Row = knjson::Value::MakeObject();
                record.Row.Set(L"name", knjson::Value(L"@bfe.dll,-1209"));
                record.Row.Set(L"nameState", knjson::Value(L"IndirectResource"));
                std::vector<BfeRecord> records{record};
                auto analysis = knjson::Value::MakeObject();
                ResolveBfeResources(resolutionMemory, layout, {process, process + 0x1000}, records, analysis);
                const auto &row = records[0].Row;
                check(row.Get(L"nameRaw").AsString(L"") == L"@bfe.dll,-1209", "resource.raw-reference-preserved");
                if (variant == 0)
                {
                    auto joined = knjson::Value::MakeObject();
                    joined.Set(L"providerKey", knjson::Value(record.Key));
                    BfeJoinReference(joined, records, 0, L"providerKey", L"provider", true);
                    check(row.Get(L"name").AsString(L"").starts_with(L"Target ") &&
                          joined.Get(L"providerNameRaw").AsString(L"") == L"@bfe.dll,-1209" &&
                          joined.Get(L"providerNameResource").Get(L"state").AsString(L"") == L"Resolved" &&
                          analysis.Get(L"resourceResolved").AsString(L"") == L"1",
                          "resource.base-and-mui-in-different-processes-resolve-and-join");
                }
                else
                {
                    check(row.Get(L"name").AsString(L"") == L"@bfe.dll,-1209" &&
                          row.Get(L"nameResource").Get(L"state").AsString(L"") ==
                              (variant == 1 ? L"ResourceDiscoveryIncomplete" : L"ResourceMuiNotMapped") &&
                          resolutionBudget.Report.State == Status::Partial,
                          "resource.incomplete-vad-scan-does-not-claim-absence");
                }
            }
            for (unsigned variant = 0; variant < 8; ++variant)
            {
                auto localized = ResourcePeFixture(true, false, 1224);
                if (variant == 2)
                {
                    localized[0x4a0] = 9;
                    std::memcpy(localized.data() + 0x6a0, L"en-US", 12);
                }
                mapFile(subsection + 0x100, control + 0x100, ptes + 0x100, 0x20000, localized);
                auto targetBytes = memory;
                targetBytes.Put(process + 0x2080, 0);
                if (variant == 6)
                {
                    targetBytes.Put(vad + 8, vad + 0x3000);
                }
                BfeRecord policy;
                policy.Key = L"{AA6A7D87-7F8F-4D2A-BE53-FDA555CD5FE3}";
                policy.Row.Set(L"key", knjson::Value(policy.Key));
                policy.Row.Set(L"serviceName", knjson::Value(variant == 3 ? L"Other" : L"Policyagent"));
                policy.Row.Set(L"serviceNameState", knjson::Value(L"Present"));
                policy.Row.Set(L"name", knjson::Value(L"@polstore.dll,-5013"));
                policy.Row.Set(L"description", knjson::Value(L"@polstore.dll,-5014"));
                policy.Row.Set(L"nameState", knjson::Value(L"IndirectResource"));
                policy.Row.Set(L"descriptionState", knjson::Value(L"IndirectResource"));
                std::vector<BfeRecord> records{policy, BfeRecord()};
                records[1].Row.Set(L"description", knjson::Value(L"@bfe.dll,-1224"));
                if (variant == 4)
                {
                    records[1].Row.Set(L"name", knjson::Value(L"@polstore.dll,-5013"));
                }
                WalkBudget resourceBudget;
                resourceBudget.Cancelled = [variant]()
                {
                    return variant == 7;
                };
                ResourceMemory reader(targetBytes, architecture, resourceBudget);
                auto analysis = knjson::Value::MakeObject();
                ResolveBfeResources(reader, layout, {process, process + 0x1000, process + 0x2000}, records, analysis,
                                    nullptr, variant == 5 ? 0 : 2, variant != 1);
                const auto &row = records.front().Row;
                if (variant != 0)
                {
                    check(analysis.Get(L"resourceProfileResolved").IsNull() &&
                          row.Get(L"nameResource").Get(L"source").IsNull() &&
                          row.Get(L"descriptionResource").Get(L"source").IsNull() &&
                          row.Get(L"nameState").AsString(L"") != L"ResolvedResource" &&
                          row.Get(L"descriptionState").AsString(L"") != L"ResolvedResource",
                          "resource.profile-requires-build-locale-unique-policy-and-complete-scans");
                    continue;
                }
                auto joined = knjson::Value::MakeObject();
                joined.Set(L"providerKey", knjson::Value(policy.Key));
                BfeJoinReference(joined, records, 0, L"providerKey", L"provider", true);
                check(!resourceBudget.Stopped && analysis.Get(L"resourceResolved").AsString(L"") == L"3" &&
                      analysis.Get(L"resourceTargetResolved").AsString(L"") == L"1" &&
                      analysis.Get(L"resourceProfileResolved").AsString(L"") == L"2" &&
                      analysis.Get(L"resourceFallbacks").AsString(L"") == L"0" &&
                      analysis.Get(L"localizationComplete").AsBool(false) && !analysis.Get(L"resourceCatalogComplete").AsBool(true),
                      "resource.guest-pair-counted-once-with-separate-provenance");
                check(row.Get(L"name").AsString(L"") == L"Microsoft Corporation" &&
                      row.Get(L"description").AsString(L"") == L"Microsoft Windows IPsec \uc815\ucc45 \uc5d0\uc774\uc804\ud2b8" &&
                      row.Get(L"nameState").AsString(L"") == L"ResolvedResource" &&
                      row.Get(L"descriptionState").AsString(L"") == L"ResolvedResource" &&
                      joined.Get(L"providerNameRaw").AsString(L"") == L"@polstore.dll,-5013" &&
                      joined.Get(L"providerDescriptionRaw").AsString(L"") == L"@polstore.dll,-5014" &&
                      joined.Get(L"providerNameResource").Get(L"source").AsString(L"") == L"GuestMuiProfile" &&
                      joined.Get(L"providerDescriptionResource").Get(L"storedUnits").AsString(L"") == L"31" &&
                      joined.Get(L"providerDescriptionResource").Get(L"targetLookupState").AsString(L"") == L"ResourceDiscoveryIncomplete",
                      "resource.guest-pair-output-includes-text-raw-and-source-in-joins");
            }
        }
        else if (mutation == 7)
        {
            check(result.Get(L"state").AsString(L"") == L"Resolved" && result.Get(L"language").IsNull() &&
                  result.Get(L"file").AsString(L"").ends_with(L"bfe.dll"), "resource.module-without-mui-uses-direct-string-table");
        }
        else
        {
            check(result.Get(L"state").AsString(L"") != L"Resolved" && result.Get(L"value").IsNull(),
                  "resource.mismatch-malformed-missing-and-ambiguous-mui-not-guessed");
        }
    }
}
} // namespace knself
