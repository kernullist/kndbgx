#pragma once
#include "../core/DriverEvent.h"
#include "../cmd/AddressEvidence.h"
#include "../cmd/SessionCompare.h"
#include "../cmd/IdaHandoff.h"

#include "PureRegression.h"
#include "../core/DriverEvidence.h"
#include "../core/IrpAnalysis.h"
#include "../core/EtwEvidence.h"
#include "../util/ArtifactWriter.h"
#include "../util/SnapshotStore.h"
#include "../cmd/Dispatcher.h"
#include "../cmd/CommandSpec.h"
#include <set>

namespace knself
{
inline knjson::Value SarifFixture()
{
    knjson::Value document;
    knjson::Parse(
        LR"({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL fixture","rules":[{"id":"cpp/test","defaultConfiguration":{"level":"error"}}]}},"results":[{"ruleIndex":0,"message":{"text":"Fixture finding"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"driver.c"},"region":{"startLine":42}}}],"suppressions":[{"kind":"inSource","status":"accepted"}]}]}]})",
        &document);
    return document;
}

inline kncore::IrpLayout IrpFixtureLayout()
{
    kncore::IrpLayout layout;
    layout.HeaderBytes = 128;
    layout.StackBytes = 64;
    auto add = [](auto &fields, const wchar_t *name, uint32_t offset, uint32_t size)
    {
        kncore::FieldInfo field;
        field.Offset = offset;
        field.Size = size;
        fields[name] = field;
    };
    add(layout.Header, L"Type", 0, 2);
    add(layout.Header, L"Size", 2, 2);
    add(layout.Header, L"StackCount", 4, 1);
    add(layout.Header, L"CurrentLocation", 5, 1);
    uint32_t offset = 8;
    for (const wchar_t *name :
         {L"MdlAddress", L"UserBuffer", L"CancelRoutine", L"SystemBuffer", L"Thread", L"CurrentStackLocation", L"Information"})
    {
        add(layout.Header, name, offset, 8);
        offset += 8;
    }
    add(layout.Header, L"Flags", 64, 4);
    add(layout.Header, L"Status", 68, 4);
    add(layout.Header, L"Cancel", 72, 1);
    add(layout.Header, L"PendingReturned", 73, 1);
    add(layout.Header, L"RequestorMode", 74, 1);
    add(layout.Stack, L"MajorFunction", 0, 1);
    add(layout.Stack, L"MinorFunction", 1, 1);
    add(layout.Stack, L"Control", 3, 1);
    offset = 8;
    for (const wchar_t *name : {L"DeviceObject", L"FileObject", L"CompletionRoutine", L"Context", L"Type3InputBuffer"})
    {
        add(layout.Stack, name, offset, 8);
        offset += 8;
    }
    add(layout.Stack, L"IoControlCode", 48, 4);
    add(layout.Stack, L"InputBufferLength", 52, 4);
    add(layout.Stack, L"OutputBufferLength", 56, 4);
    return layout;
}

inline void RunKernelAnalysisRegression(CheckFn check)
{
    using namespace kncore;
    const auto ioctl = DecodeIoctl(0x8000e007u);
    check(ioctl.Get(L"vendorDevice").AsBool(false) && ioctl.Get(L"vendorFunction").AsBool(false) &&
              ioctl.Get(L"function").AsString(L"") == Hex(0x801) && ioctl.Get(L"method").AsString(L"") == L"METHOD_NEITHER" &&
              ioctl.Get(L"access").AsString(L"") == L"FILE_READ_ACCESS | FILE_WRITE_ACCESS",
          "kernel.ioctl-vendor-method-access-bits");
    check(!DecodeIoctl(0).Get(L"vendorDevice").AsBool(true) && DecodeIoctl(0).Get(L"access").AsString(L"") == L"FILE_ANY_ACCESS",
          "kernel.ioctl-zero-is-decodable");
    check(!DecodeNtStatus(0x80000005).Get(L"ntSuccess").AsBool(true) &&
              DecodeNtStatus(0xc0000005).Get(L"severity").AsString(L"") == L"Error" &&
              DecodeNtStatus(0x40000000).Get(L"ntSuccess").AsBool(false),
          "kernel.ntstatus-signed-success-and-severity");
    const auto kasan = DecodeBugcheck(0x1f2, {0xffff800000000123, 8, 0xfffff80012345678, 0x187});
    check(kasan.Get(L"address").AsString(L"") == L"0xffff800000000123" && kasan.Get(L"access").AsString(L"") == L"write" &&
              kasan.Get(L"shadowMeaning").AsString(L"") == L"Freed pool",
          "kernel.kasan-64bit-address-and-shadow");
    check(DecodeBugcheck(0x1f2, {0, 0, 0, 0x200}).Get(L"uninterpretedBits").AsString(L"") == Hex(0x200),
          "kernel.kasan-retains-unknown-bits");
    check(DecodeBugcheck(0xffffffff, {}).Get(L"name").AsString(L"").starts_with(L"Unknown"), "kernel.unknown-bugcheck-not-guessed");
    std::set<std::wstring> names;
    bool recipesValid = true;
    for (const auto &recipe : DiagnosticRecipes())
    {
        const auto operand = recipe.Operand == DiagnosticOperand::Address ? L"ffff800000001234"
                             : recipe.Operand == DiagnosticOperand::None  ? L""
                                                                          : L"driver.sys";
        recipesValid = recipesValid && names.insert(recipe.Name).second && DiagnosticCommand(recipe, operand).has_value();
        for (const wchar_t *bad : {L"0; g", L"0\n!verifier -disable", L"-disable", L"$(evil)", L"x y", L"\"file\"", L"@rip", L"x|g"})
        {
            recipesValid = recipesValid && !DiagnosticCommand(recipe, bad);
        }
    }
    check(recipesValid && names.size() >= 40, "kernel.recipes-unique-and-reject-command-injection");
    check(!DiagnosticCommand(*FindDiagnostic(L"device"), L"0") && !DiagnosticCommand(*FindDiagnostic(L"wdf-driver"), L""),
          "kernel.required-diagnostic-operands");
    check(DiagnosticCommand(*FindDiagnostic(L"wdf-driver"), L"TEST.SYS").value_or(L"") == L"!wdfkd.wdfdriverinfo TEST 0x31",
          "kernel.wdf-module-normalization");
    check(DiagnosticCommand(*FindDiagnostic(L"verifier"), L"").value_or(L"") == L"!verifier 3", "kernel.verifier-fixed-read-only-flags");
    auto layout = IrpFixtureLayout();
    constexpr uint64_t irpAddress = 0xffff800000001000;
    std::vector<unsigned char> irp(256);
    StoreFixture(irp, 0, uint16_t(6));
    StoreFixture(irp, 2, uint16_t(256));
    irp[4] = 2;
    irp[5] = 2;
    StoreFixture(irp, 48, irpAddress + 192);
    irp[128] = 14;
    irp[131] = 0xe0;
    StoreFixture(irp, 176, uint32_t(0x8000e007));
    auto observed = InspectIrpBytes(irpAddress, irp, layout);
    check(observed.State == Status::Success && observed.Rows.Items().size() == 3 && observed.Collected.Complete,
          "kernel.irp-complete-fixture");
    check(observed.Rows.Items()[1].Get(L"ioctl").Get(L"method").AsString(L"") == L"METHOD_NEITHER" &&
              observed.Rows.Items()[1].Get(L"invokeOnCancel").AsBool(false) && observed.Rows.Items()[2].Get(L"current").AsBool(false),
          "kernel.irp-stack-ioctl-and-completion");
    check(InspectIrpBytes(irpAddress, std::span(irp).first(255), layout).State == Status::Unavailable, "kernel.irp-short-read-rejected");
    irp[5] = 3;
    StoreFixture(irp, 48, irpAddress + 256);
    check(InspectIrpBytes(irpAddress, irp, layout).State == Status::Success, "kernel.irp-before-first-stack-slot");
    irp[5] = 0;
    check(InspectIrpBytes(irpAddress, irp, layout).State == Status::Unavailable, "kernel.irp-zero-current-location");
    irp[5] = 2;
    check(InspectIrpBytes(irpAddress, irp, layout).State == Status::Partial, "kernel.irp-stack-pointer-inconsistency");
    StoreFixture(irp, 48, irpAddress + 192);
    layout.Header.erase(L"Status");
    check(InspectIrpBytes(irpAddress, irp, layout).Rows.Items()[0].Get(L"status").IsNull() &&
              InspectIrpBytes(irpAddress, irp, layout).State == Status::Partial,
          "kernel.irp-missing-field-is-null-and-partial");
    check(!ValidIrpGeometry(UINT64_MAX - 10, 6, 256, 128, 64, 2, 2) && !ValidIrpGeometry(0, 6, 256, 128, 64, 255, 1),
          "kernel.irp-overflow-and-stack-budget");
    for (bool is64 : {false, true})
    {
        auto bytes = PeFixture(is64);
        bytes.resize(0x600);
        const auto audit = AuditDriverPe(bytes);
        check(audit.State == Status::Success && audit.Rows.Items()[0].Get(L"is64").AsBool(!is64) == is64,
              is64 ? "kernel.pe64-audit" : "kernel.pe32-audit");
        const size_t section = 0x98 + (is64 ? sizeof(IMAGE_OPTIONAL_HEADER64) : sizeof(IMAGE_OPTIONAL_HEADER32));
        std::memcpy(bytes.data() + section, "KASAN", 5);
        StoreFixture(bytes, section + offsetof(IMAGE_SECTION_HEADER, Characteristics),
                     DWORD(IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE));
        const auto wx = AuditDriverPe(bytes);
        check(wx.Findings.Items().size() == 1 && wx.Rows.Items()[0].Get(L"kasanSectionPresent").AsBool(false),
              is64 ? "kernel.pe64-kasan-and-wx" : "kernel.pe32-kasan-and-wx");
        bytes.resize(0x400);
        check(AuditDriverPe(bytes).State == Status::InvalidInput, is64 ? "kernel.pe64-truncated-section" : "kernel.pe32-truncated-section");
    }
    auto pe = PeFixture(true);
    pe.resize(0x600);
    const size_t importOffset =
        0x98 + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) + IMAGE_DIRECTORY_ENTRY_IMPORT * sizeof(IMAGE_DATA_DIRECTORY);
    StoreFixture(pe, importOffset, IMAGE_DATA_DIRECTORY{0x1000, 40});
    IMAGE_IMPORT_DESCRIPTOR descriptor = {};
    descriptor.Name = 0x1080;
    descriptor.OriginalFirstThunk = 0x1090;
    descriptor.FirstThunk = 0x1090;
    StoreFixture(pe, 0x400, descriptor);
    std::memcpy(pe.data() + 0x480, "ntoskrnl.exe", 13);
    StoreFixture(pe, 0x490, uint64_t(0x10b0));
    std::memcpy(pe.data() + 0x4b2, "ExAllocatePool2", 16);
    const auto imports = AuditDriverPe(pe);
    check(imports.State == Status::Success && imports.Rows.Items().back().Get(L"name").AsString(L"") == L"ExAllocatePool2",
          "kernel.pe-import-rva-translation");
    StoreFixture(pe, 0x490, uint64_t(UINT64_MAX - 0x8000000000000000ULL));
    check(AuditDriverPe(pe).State == Status::Partial, "kernel.pe-malformed-import-is-partial");
    check(AuditDriverPe(
              pe,
              []()
              {
                  return true;
              }).State == Status::Cancelled,
          "kernel.pe-import-cancellation");
    auto sarif = ImportSarif(SarifFixture());
    check(sarif.State == Status::Success && sarif.Rows.Items().size() == 2, "kernel.sarif-valid-inline-import");
    const auto &finding = sarif.Rows.Items()[1];
    check(finding.Get(L"ruleId").AsString(L"") == L"cpp/test" && finding.Get(L"level").AsString(L"") == L"error" &&
              finding.Get(L"suppressions").Items().size() == 1 && finding.Get(L"rawResult").Get(L"locations").Items().size() == 1,
          "kernel.sarif-rule-default-and-suppression-retained");
    auto invalid = SarifFixture();
    invalid.Set(L"version", knjson::Value(L"1.0.0"));
    check(ImportSarif(invalid).State == Status::InvalidInput, "kernel.sarif-version-rejected");
    check(ImportSarif(
              SarifFixture(),
              []()
              {
                  return true;
              }).State == Status::Cancelled,
          "kernel.sarif-cancellation");
    auto many = SarifFixture();
    auto manyRuns = knjson::Value::MakeArray();
    auto manyRun = many.Get(L"runs").Items()[0];
    auto manyResults = knjson::Value::MakeArray();
    for (unsigned i = 0; i < 4096; ++i)
    {
        manyResults.Push(manyRun.Get(L"results").Items()[0]);
    }
    manyRun.Set(L"results", manyResults);
    manyRuns.Push(manyRun);
    manyRuns.Push(many.Get(L"runs").Items()[0]);
    many.Set(L"runs", manyRuns);
    check(!ImportSarif(many).Collected.Complete, "review.sarif-exact-limit-cannot-hide-later-runs");
    auto badRule = SarifFixture();
    auto badRuleRun = badRule.Get(L"runs").Items()[0];
    auto badRuleResult = badRuleRun.Get(L"results").Items()[0];
    badRuleResult.Set(L"ruleIndex", knjson::Value(12.0));
    auto badItems = knjson::Value::MakeArray();
    badItems.Push(badRuleResult);
    badRuleRun.Set(L"results", badItems);
    auto badRuns = knjson::Value::MakeArray();
    badRuns.Push(badRuleRun);
    badRule.Set(L"runs", badRuns);
    check(ImportSarif(badRule).State == Status::Partial, "review.sarif-invalid-rule-index-is-not-complete");
    auto invalidCertificate = PeFixture(true);
    invalidCertificate.resize(0x600);
    StoreFixture(invalidCertificate,
                 0x98 + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) + IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof(IMAGE_DATA_DIRECTORY),
                 IMAGE_DATA_DIRECTORY{0xfffffff8, 256});
    check(AuditDriverPe(invalidCertificate).State == Status::Partial, "review.pe-invalid-certificate-directory-is-partial");
    check(!ValidIrpGeometry(UINT64_MAX - 255, 6, 256, 128, 64, 2, 3), "review.irp-one-past-pointer-cannot-wrap");
    auto overlap = PeFixture(true);
    overlap.resize(0x600);
    StoreFixture(overlap, 0x98 + sizeof(IMAGE_OPTIONAL_HEADER64) + offsetof(IMAGE_SECTION_HEADER, VirtualAddress), DWORD(0x200));
    check(AuditDriverPe(overlap).State == Status::Partial, "review.pe-section-header-overlap-is-partial");
    auto configPe = PeFixture(true);
    configPe.resize(0x600);
    IMAGE_LOAD_CONFIG_DIRECTORY64 config = {};
    config.Size = sizeof(config);
    config.GuardFlags = 0x100;
    config.GuardCFFunctionCount = 0x20000000000001;
    StoreFixture(configPe, 0x400, config);
    StoreFixture(configPe,
                 0x98 + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) + IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG * sizeof(IMAGE_DATA_DIRECTORY),
                 IMAGE_DATA_DIRECTORY{0x1000, sizeof(config)});
    check(AuditDriverPe(configPe).Rows.Items()[0].Get(L"guardCfFunctionCount").AsString(L"") == Hex(config.GuardCFFunctionCount),
          "kernel.pe-load-config-exact-64bit-count");
    StoreFixture(configPe, 0x400, DWORD(0xffff));
    check(AuditDriverPe(configPe).State == Status::Partial, "review.pe-load-config-declared-size-bounded");
    StoreFixture(configPe, 0x98 + offsetof(IMAGE_OPTIONAL_HEADER64, SizeOfHeaders), DWORD(0x2000));
    check(AuditDriverPe(configPe).State == Status::InvalidInput, "review.pe-file-header-range-bounded");
    size_t index = 1;
    check(!JsonIndex(knjson::Value(0.5), 3, index) && !JsonIndex(knjson::Value(-1.0), 3, index) && !JsonIndex(knjson::Value(3.0), 3, index),
          "kernel.sarif-index-bounds");
    knengine::DbgSession detached;
    check(kncmd::DispatchCommand(detached, L"ioctl 100000000").Data.State == Status::InvalidInput, "kernel.dispatch-32bit-overflow");
    check(kncmd::DispatchCommand(detached, L"bugcheck-decode 1f2 1 2 3 187").Data.State == Status::Success,
          "kernel.dispatch-offline-kasan");
    check(kncmd::DispatchCommand(detached, L"diagnose locks").Data.State == Status::Unavailable,
          "kernel.dispatch-diagnostic-requires-target");
    check(kncmd::DispatchCommand(detached, L"etl-import missing.etl 16385").Data.State == Status::InvalidInput,
          "kernel.etl-row-budget-input");
    check(kncmd::DispatchCommand(detached, L"sarif-import missing.sarif").Data.State == Status::IOError, "kernel.sarif-missing-file");
    check(kncmd::DispatchCommand(detached, L"driver-audit missing.sys").Data.State == Status::IOError, "kernel.driver-missing-file");
    check(kncmd::DispatchCommand(detached, L"diag-catalog").Data.Rows.Items().size() == DiagnosticRecipes().size(),
          "kernel.diagnostic-catalog-dispatch");
    knjson::Value message;
    knjson::Value ruleMessage;
    knjson::Parse(LR"({"id":"diagnostic","arguments":["buffer"]})", &message);
    knjson::Parse(LR"({"messageStrings":{"diagnostic":{"text":"Check {0}: {{bound}}"}}})", &ruleMessage);
    check(SarifMessage(message, ruleMessage, {}).value_or(L"") == L"Check buffer: {bound}",
          "kernel.sarif-message-id-arguments-and-escaping");
    knjson::Parse(LR"({"text":"Value {9}","arguments":["x"]})", &message);
    check(!SarifMessage(message, {}, {}), "kernel.sarif-missing-format-argument");
    message.Set(L"text", knjson::Value(std::wstring(4096, L'x')));
    check(!SarifMessage(message, {}, {}), "kernel.sarif-render-budget-retains-raw-only");
    auto componentDoc = SarifFixture();
    auto componentRun = componentDoc.Get(L"runs").Items()[0];
    auto componentResult = componentRun.Get(L"results").Items()[0];
    knjson::Value ruleReference;
    knjson::Parse(LR"({"toolComponent":{"index":0},"index":0})", &ruleReference);
    componentResult.Set(L"rule", ruleReference);
    auto componentResults = knjson::Value::MakeArray();
    componentResults.Push(componentResult);
    componentRun.Set(L"results", componentResults);
    auto componentRuns = knjson::Value::MakeArray();
    componentRuns.Push(componentRun);
    componentDoc.Set(L"runs", componentRuns);
    const auto externalRule = ImportSarif(componentDoc);
    check(externalRule.State == Status::Partial && externalRule.Rows.Items()[1].Get(L"level").AsString(L"") == L"unknown",
          "review.sarif-extension-rule-never-uses-driver-default");
    std::vector<unsigned char> payload(300, 0xab);
    EVENT_RECORD event = {};
    event.EventHeader.TimeStamp.QuadPart = 0x123456789abcdef;
    event.EventHeader.EventDescriptor.Keyword = UINT64_MAX;
    event.EventHeader.ProcessId = 42;
    event.BufferContext.ProcessorNumber = 7;
    event.BufferContext.Alignment = 255;
    event.UserData = payload.data();
    event.UserDataLength = static_cast<USHORT>(payload.size());
    const auto eventRow = EtwHeaderRow(&event);
    check(eventRow.Get(L"processor").AsString(L"") == L"7", "review.etw-legacy-cpu-does-not-include-alignment-byte");
    check(eventRow.Get(L"timestampFileTime").AsString(L"") == L"81985529216486895" &&
              eventRow.Get(L"keyword").AsString(L"") == Hex(UINT64_MAX),
          "kernel.etw-exact-timestamp-and-keyword");
    check(eventRow.Get(L"payloadPreviewTruncated").AsBool(false) && eventRow.Get(L"payloadPreviewHex").AsString(L"").size() == 512,
          "kernel.etw-bounded-payload-preview");
    event.EventHeader.Flags = EVENT_HEADER_FLAG_PROCESSOR_INDEX;
    event.BufferContext.ProcessorIndex = 511;
    check(EtwHeaderRow(&event).Get(L"processor").AsString(L"") == L"511", "kernel.etw-extended-cpu-index");
    check(DecodeBugcheck(0x1f2, {1, 2, 3, 0}).Get(L"addressSpace").IsNull(), "review.offline-bugcheck-not-associated-with-active-target");
    wchar_t temporary[32768] = {};
    const DWORD temporarySize = GetTempPathW(_countof(temporary), temporary);
    const auto suffix = knutil::UniqueSuffix();
    const std::wstring path = std::wstring(temporary) + L"kndbgx-kernel-evidence-" + suffix + L".bin";
    bool filesValid = temporarySize > 0 && temporarySize < _countof(temporary) && !suffix.empty();
    auto write = [&](std::span<const unsigned char> bytes)
    {
        knutil::ArtifactWriter writer;
        return filesValid && writer.Open(path) && writer.Write(bytes) && writer.Commit();
    };
    const auto fixtureText = knutil::WideToUtf8(SarifFixture().Write());
    filesValid = write(std::span(reinterpret_cast<const unsigned char *>(fixtureText.data()), fixtureText.size()));
    check(filesValid && kncmd::DispatchCommand(detached, L"sarif-import \"" + path + L"\"").Data.State == Status::Success,
          "kernel.sarif-real-file-adapter-positive");
    if (filesValid)
    {
        DeleteFileW(path.c_str());
    }
    check(DriverEventKind(L"Service Control Manager", L"System", L"7045", L"kernel mode driver", L"x.sys") == L"DriverServiceRegistration" &&
          DriverEventKind(L"Microsoft-Windows-CodeIntegrity", L"Microsoft-Windows-CodeIntegrity/Operational", L"3077", L"", L"x.sys") == L"LoadAttemptBlocked" &&
          DriverEventKind(L"Microsoft-Windows-Sysmon", L"Microsoft-Windows-Sysmon/Operational", L"6", L"", L"x.sys") == L"DriverLoadObserved" &&
          DriverEventKind(L"Other", L"System", L"6", L"", L"x.sys").empty(), "investigation.registration-block-and-load-remain-distinct");
    auto filePe = PeFixture(true);
    filePe.resize(0x600);
    filesValid = write(filePe);
    const auto fileAudit = filesValid ? kncmd::DispatchCommand(detached, L"driver-audit \"" + path + L"\"") : kncmd::CommandResult{};
    check(filesValid && fileAudit.Data.State == Status::Success &&
              fileAudit.Data.Rows.Items().back().Get(L"sha256").AsString(L"").size() == 64,
          "kernel.driver-file-audit-hash-and-signature-adapter");
    if (filesValid)
    {
        const std::wstring reference = path + L".json";
        const auto digest = fileAudit.Data.Rows.Items().back().Get(L"sha256").AsString(L"");
        const auto doc = knutil::WideToUtf8(L"{\"schema\":\"kndbgx.driver-reference.v1\",\"source\":\"fixture\",\"revision\":\"1\",\"asOf\":\"2026-01-01\",\"entries\":[{\"kind\":\"maliciousHash\",\"sha256\":\"" + digest + L"\"}]}" );
        knutil::ArtifactWriter list;
        const bool created = list.Open(reference) && list.Write(std::span(reinterpret_cast<const unsigned char *>(doc.data()), doc.size())) && list.Commit();
        const auto card = created ? kncmd::DispatchCommand(detached, L"driver-trust \"" + path + L"\" \"" + reference + L"\"") : kncmd::CommandResult{};
        const auto text = card.Data.Rows.Write();
        check(created && card.Data.State == Status::Success && text.find(L"MaliciousFileHashMatch") != text.npos &&
              text.find(L"Not established by file evidence") != text.npos && text.find(L"Unverified") != text.npos,
              "investigation.hash-match-does-not-prove-abuse-or-memory-identity");
        const auto missingCatalog = path + L".missing.cat";
        const auto partial = created ? kncmd::DispatchCommand(detached, L"driver-trust \"" + path + L"\" \"" + reference + L"\" \"" + missingCatalog + L"\"") : kncmd::CommandResult{};
        bool identified = false;
        for (const auto &limit : partial.Data.Limitations.Items())
            if (limit.Get(L"catalog").AsString(L"") == missingCatalog && !limit.Get(L"reason").AsString(L"").empty()) identified = true;
        check(created && identified && partial.Data.State == Status::Partial && !partial.Data.Collected.Complete &&
              partial.Data.Rows.Write().find(L"MaliciousFileHashMatch") != std::wstring::npos,
              "investigation.unavailable-selected-catalog-keeps-hash-and-reports-partial");
        const std::wstring vulnerableList = path + L".vulnerable.json";
        const auto vulnerableDoc = knutil::WideToUtf8(
            LR"({"schema":"kndbgx.driver-reference.v1","source":"fixture","revision":"1","asOf":"2026-01-01","entries":[{"kind":"vulnerableVersion","publisher":"Example Lab","product":"Demo","fileName":"demo.sys","min":"1.2.0.0","max":"1.2.3.9"}]})");
        knutil::ArtifactWriter vulnerable;
        const bool vulnerableCreated =
            vulnerable.Open(vulnerableList) &&
            vulnerable.Write(std::span(reinterpret_cast<const unsigned char *>(vulnerableDoc.data()), vulnerableDoc.size())) &&
            vulnerable.Commit();
        const auto vulnerableCard = vulnerableCreated
                                        ? kncmd::DispatchCommand(detached, L"driver-trust \"" + path + L"\" \"" + vulnerableList + L"\"")
                                        : kncmd::CommandResult{};
        const auto vulnerableText = vulnerableCard.Data.Rows.Write();
        check(vulnerableCreated && vulnerableCard.Data.State == Status::Partial &&
              vulnerableText.find(L"PublisherUnverified") != vulnerableText.npos &&
              vulnerableText.find(L"VulnerableVersionMatch") == vulnerableText.npos &&
              vulnerableText.find(L"FilenameOnly") == vulnerableText.npos,
              "investigation.unverified-publisher-defers-version-judgment");
        if (vulnerableCreated) DeleteFileW(vulnerableList.c_str());
        if (created) DeleteFileW(reference.c_str());
    }
    check(filesValid && kncmd::DispatchCommand(detached, L"etl-import \"" + path + L"\"").Data.State == Status::IOError,
          "kernel.etl-corrupt-file-rejected-by-native-reader");
    if (filesValid)
    {
        DeleteFileW(path.c_str());
    }

    // The candidate range decides which references belong to it. An address one past the
    // range end is a different object and must not be folded in.
    knjson::Value candidateRow;
    knjson::Parse(LR"({"kind":"MapperImage","baseAddress":"0xffff800000001000","size":"4096"})", &candidateRow);
    const auto candidateRange = kncmd::evidence::CandidateFromRow(candidateRow);
    check(candidateRange.Usable && candidateRange.Base == 0xffff800000001000ull && candidateRange.Size == 4096 &&
              !candidateRange.SizeFromPeImage,
          "investigation.candidate-range-uses-the-observed-mapping");
    knjson::Value peSizedCandidate;
    knjson::Parse(LR"({"kind":"MapperImage","baseAddress":"0xffff800000001000","size":"0","imageSize":"8192"})",
                  &peSizedCandidate);
    check(kncmd::evidence::CandidateFromRow(peSizedCandidate).SizeFromPeImage,
          "investigation.pe-image-size-is-not-the-observed-mapping");
    kncore::StoredResult candidate;
    candidate.Id = L"mapper-fixture";
    candidate.Data.CommandId = L"!mapper";
    candidate.Data.Stamp = kncore::SessionStamp{L"fixture", 1, 2, 3, 4};
    candidate.Data.Rows.Push(candidateRow);
    kncore::StoredResult references;
    references.Id = L"callbacks-fixture";
    references.Data.CommandId = L"!callbacks";
    references.Data.Stamp = candidate.Data.Stamp;
    auto inside = knjson::Value::MakeObject();
    inside.Set(L"kind", knjson::Value(L"RoutineObservation"));
    inside.Set(L"family", knjson::Value(L"Notify.Process"));
    inside.Set(L"routine", knjson::Value(L"0xffff800000001000"));
    inside.Set(L"ownership", knjson::Value(L"ObservedImageRange"));
    references.Data.Rows.Push(inside);
    references.Data.Rows.Push(inside);
    auto pastEnd = knjson::Value::MakeObject();
    pastEnd.Set(L"kind", knjson::Value(L"RoutineObservation"));
    pastEnd.Set(L"family", knjson::Value(L"Notify.Process"));
    pastEnd.Set(L"routine", knjson::Value(L"0xffff800000002000"));
    pastEnd.Set(L"ownership", knjson::Value(L"ObservedImageRange"));
    references.Data.Rows.Push(pastEnd);
    std::vector<std::pair<std::wstring, std::shared_ptr<const kncore::StoredResult>>> sources;
    sources.emplace_back(references.Id, std::make_shared<const kncore::StoredResult>(references));
    const auto hits = kncmd::evidence::ReferencesInRange(sources, candidate, candidateRange, candidate.Data.Stamp);
    check(hits.size() == 2 && hits[0].Offset == 0 && hits[0].RoutineValue && !hits[0].Duplicate && hits[1].Duplicate,
          "investigation.reference-range-end-and-repeats-are-distinguished");
    check(kncmd::evidence::RoutineValuedField(L"routine") && !kncmd::evidence::RoutineValuedField(L"slot") &&
              kncmd::evidence::OwnershipDerived(L"IncompleteModuleInventory"),
          "investigation.routine-value-and-ownership-evidence-are-separate");
    check(!kncmd::evidence::RoutineValuedField(L"dispatchSlot") && !kncmd::evidence::RoutineValuedField(L"StartAddress"),
          "investigation.dispatch-storage-and-unloaded-image-start-are-not-routines");
    auto staleSource = references;
    staleSource.Data.State = Status::StaleContext;
    const auto staleHits = kncmd::evidence::ReferencesInRange(
        {{staleSource.Id, std::make_shared<const kncore::StoredResult>(staleSource)}}, candidate, candidateRange, candidate.Data.Stamp);
    check(staleHits.empty(), "investigation.failed-captures-cannot-corroborate-an-address");
    for (const auto *name : {L"driver-sessions", L"driver-timeline", L"driver-handoff"})
    {
        auto offline = references.Data;
        offline.CommandId = name;
        check(kncore::ResultAddressFields(inside, &offline).Items().empty(),
              "investigation.offline-reports-do-not-borrow-live-addresses");
    }
    auto otherStop = references.Data;
    ++otherStop.Stamp.StopEpoch;
    const bool retainedInputs = kncore::Results().Publish(candidate.Id, candidate.Data, L"") &&
                                kncore::Results().Publish(L"other-stop-fixture", otherStop, L"");
    const auto historical = kncmd::DispatchCommand(detached, L"driver-address mapper-fixture 0 other-stop-fixture");
    check(retainedInputs && historical.Data.State == Status::Partial &&
              historical.Output.find(L"SourceCaptureMismatch") != std::wstring::npos &&
              !historical.Data.Rows.Items().empty() &&
              kncore::ResultAddressFields(historical.Data.Rows.Items()[0], &historical.Data).Items().empty(),
          "investigation.historical-candidates-keep-their-original-address-context");
    auto current = candidate.Data;
    current.Stamp = detached.RefreshStamp();
    auto moduleInventory = current;
    moduleInventory.CommandId = L"lm";
    moduleInventory.Rows = knjson::Value::MakeArray();
    knjson::Value trailingModule;
    knjson::Parse(LR"({"kind":"Module","name":"test.sys","base":"0xffff800000001ff0","size":"32"})", &trailingModule);
    moduleInventory.Rows.Push(trailingModule);
    const bool currentInputs = kncore::Results().Publish(L"current-mapper", current, L"") &&
                               kncore::Results().Publish(L"current-modules", moduleInventory, L"");
    const auto addressView = kncmd::DispatchCommand(detached, L"driver-address current-mapper 0 current-modules");
    check(currentInputs && !addressView.Data.Rows.Items().empty() && addressView.Output.find(L"KnownModuleOverlap") != std::wstring::npos &&
              !kncore::ResultAddressFields(addressView.Data.Rows.Items()[0], &addressView.Data).Items().empty(),
          "investigation.current-address-remains-navigable-with-trailing-module-overlap");

    // A permission mask is not a read, and a reused PID is not the same process instance.
    knjson::Value handleRow;
    knjson::Parse(LR"({"kind":"ProcessHandle","targetPid":"42","targetCreateTime":"99","ownerPid":"7","grantedAccess":"0x1000"})",
                  &handleRow);
    uint32_t mask = 0;
    std::wstring handleReason;
    check(kncmd::sessions::HandleRowUsable(handleRow, L"42", L"99", &mask, &handleReason) && mask == 0x1000,
          "investigation.handle-mask-is-read-as-a-32bit-mask");
    handleRow.Set(L"grantedAccess", knjson::Value(kncore::Hex(0x1000)));
    check(kncmd::sessions::HandleRowUsable(handleRow, L"42", L"99", &mask, &handleReason) && mask == 0x1000 &&
              !kncmd::sessions::ParseAccessMask(kncore::Hex(0x100000000ull), &mask),
          "investigation.accept-collector-padded-mask-without-truncation");
    check(!kncmd::sessions::HandleRowUsable(handleRow, L"42", L"100", &mask, &handleReason) &&
              handleReason == L"TargetInstanceNotConfirmed",
          "investigation.reused-pid-is-not-the-same-target-instance");
    kncmd::sessions::HandlePhase emptyPhase, observedPhase;
    observedPhase.Comparable = true;
    observedPhase.Observations.push_back({L"handles-fixture", 0, L"7", L"99", 0x1000});
    check(kncmd::sessions::CompareHandleMasks(emptyPhase, observedPhase).empty(),
          "investigation.missing-handle-input-is-not-a-removal");
    check(!kncmd::sessions::BaselineComparable(L"26100", L"1.0", L"4.0", L"26100", L"1.0", L"4.1") &&
              kncmd::sessions::BaselineComparable(L"26100", L"1.0", L"4.0", L"26100", L"1.0", L"4.0"),
          "investigation.version-difference-withholds-the-normal-baseline");

    // A module-relative address is exported only when the capture, the module instance and
    // the loaded file bytes are all identified.
    const kncmd::handoff::ModuleRange fixtureModule{0xffff800000001000ull, 0x2000, L"demo"};
    auto bindingsDocument = knjson::Value::MakeObject();
    bindingsDocument.Set(L"schema", knjson::Value(L"kndbgx.load-bindings.v1"));
    auto bindingEntry = knjson::Value::MakeObject();
    bindingEntry.Set(L"captureId", knjson::Value(L"demo-stop-3"));
    bindingEntry.Set(L"captureSha256", knjson::Value(std::wstring(64, L'a')));
    bindingEntry.Set(L"moduleBase", knjson::Value(L"0xffff800000001000"));
    bindingEntry.Set(L"imageSize", knjson::Value(L"0x2000"));
    bindingEntry.Set(L"loadedFileSha256", knjson::Value(std::wstring(64, L'b')));
    auto bindingEntries = knjson::Value::MakeArray();
    bindingEntries.Push(bindingEntry);
    bindingsDocument.Set(L"bindings", bindingEntries);
    std::vector<kncmd::handoff::Binding> bindings;
    std::wstring bindingReason;
    check(kncmd::handoff::ParseBindings(bindingsDocument, &bindings, &bindingReason) && bindings.size() == 1 && bindings[0].Valid,
          "investigation.binding-record-needs-capture-module-and-file");
    kncmd::handoff::ModuleRange resolved;
    std::wstring rangeReason;
    check(kncmd::handoff::UniqueModuleRange({fixtureModule}, 0xffff800000001fff, &resolved, &rangeReason),
          "investigation.last-module-byte-is-inside-the-range");
    check(!kncmd::handoff::UniqueModuleRange({fixtureModule}, 0xffff800000003000, &resolved, &rangeReason) &&
              rangeReason == L"AddressOutsideSingleModule",
          "investigation.one-past-module-end-is-not-bound");
    const auto bound = kncmd::handoff::PlanHandoff(0xffff800000001010, fixtureModule, bindings, std::wstring(64, L'a'),
                                                  std::wstring(64, L'b'));
    check(bound.FileBound && bound.Rva == 0x10, "investigation.capture-module-and-file-identity-bind-the-rva");
    const auto otherFile = kncmd::handoff::PlanHandoff(0xffff800000001010, fixtureModule, bindings, std::wstring(64, L'a'),
                                                      std::wstring(64, L'c'));
    check(!otherFile.FileBound && otherFile.Reason == L"NoBindingForCaptureAndModuleInstance",
          "investigation.same-name-file-is-not-bound-to-the-capture");
    check(!kncmd::handoff::PlanHandoff(0xffff800000001010, fixtureModule, bindings, std::wstring(64, L'd'),
                                       std::wstring(64, L'b')).FileBound,
          "investigation.another-capture-is-not-bound");
    auto conflict = bindings.front();
    conflict.LoadedFileSha256 = std::wstring(64, L'e');
    check(!kncmd::handoff::PlanHandoff(0xffff800000001010, fixtureModule, {bindings.front(), conflict}, std::wstring(64, L'a'),
                                       std::wstring(64, L'b')).FileBound,
          "investigation.conflicting-records-do-not-bind-the-selected-file");
    check(kncmd::handoff::UniqueModuleRange({fixtureModule, fixtureModule}, fixtureModule.Base, &resolved, &rangeReason),
          "investigation.repeated-identical-module-observations-are-one-owner");
    std::wstring rangeProblem;
    check(kncmd::handoff::ValidateReadRanges({{0x1000, 0x20}, {0x1020, 0x10}}, &rangeProblem),
          "investigation.contiguous-acquired-ranges-are-kept");
    check(!kncmd::handoff::ValidateReadRanges({{0x1000, 0x20}, {0x1010, 0x10}}, &rangeProblem) &&
              rangeProblem == L"OverlappingRanges",
          "investigation.overlapping-acquired-ranges-are-refused");
    check(!kncmd::handoff::ValidateReadRanges({{0x1000, 0}}, &rangeProblem),
          "investigation.zero-sized-acquired-range-is-refused");
    check(kncmd::handoff::ValidateReadRanges({{UINT64_MAX, 1}}, &rangeProblem) &&
              !kncmd::handoff::ValidateReadRanges({{UINT64_MAX, 2}}, &rangeProblem),
          "investigation.last-byte-valid-wrapped-read-refused");
    knjson::Value memoryRows;
    knjson::Parse(LR"([{"kind":"MemoryBytes","address":"0x1000","bytes":[65,66,null,null,69]},{"kind":"MemoryBytes","address":"0x1005","bytes":[70,71]},{"kind":"MemoryBytes","address":"0x1010","bytes":[null,null]}])",
                  &memoryRows);
    const auto acquired = kncmd::handoff::AcquiredRangesOf(memoryRows);
    check(acquired.size() == 2 && acquired[0].Start == 0x1000 && acquired[0].Size == 2 && acquired[1].Start == 0x1004 &&
              acquired[1].Size == 3,
          "investigation.unread-bytes-are-not-exported-as-acquired");
    auto repeated = knjson::Value::MakeArray();
    for (size_t i = 0; i < 65; ++i)
    {
        repeated.Push(memoryRows.Items()[0]);
    }
    repeated.Push(memoryRows.Items()[1]);
    const auto merged = kncmd::handoff::AcquiredRangesOf(repeated);
    check(merged.size() == 2 && merged.back().Size == 3, "investigation.repeated-reads-do-not-hide-later-acquired-bytes");
    knjson::Value mixedRows;
    knjson::Parse(LR"([{"kind":"Other","address":"0x2000","bytes":[1]},{"kind":"MemoryBytes","address":"0x2100","bytes":[-1,256,"?",true]}])",
                  &mixedRows);
    check(kncmd::handoff::AcquiredRangesOf(mixedRows).empty(), "investigation.only-read-byte-values-are-acquired");
    check(kncmd::DispatchCommand(detached, L"driver-address missing-result 0").Data.State == Status::InvalidInput,
          "investigation.address-command-needs-a-retained-result");
    check(kncmd::DispatchCommand(detached, L"driver-handoff missing-result 0 missing.json missing.bin").Data.State == Status::InvalidInput,
          "investigation.handoff-command-needs-a-retained-result");
    // A mapper candidate row carries no bytes of its own, so the capture's retained memory
    // rows are the only evidence of the ranges that were acquired around the candidate.
    kncore::Result handoffMapperFixture;
    handoffMapperFixture.CommandId = L"!mapper";
    handoffMapperFixture.Stamp = kncore::SessionStamp{L"handoff-fixture", 7, 8, 9, 10};
    handoffMapperFixture.Rows.Push(candidateRow);
    kncore::Result handoffMemoryFixture;
    handoffMemoryFixture.CommandId = L"!memory";
    handoffMemoryFixture.Stamp = handoffMapperFixture.Stamp;
    knjson::Value acquiredRows;
    knjson::Parse(LR"([{"kind":"MemoryBytes","address":"0xffff800000003000","addressSpace":"virtual","bytes":[65,66,69]}])",
                  &acquiredRows);
    for (const auto &row : acquiredRows.Items())
    {
        handoffMemoryFixture.Rows.Push(row);
    }
    const std::wstring handoffBindings = path + L".bindings.json";
    const auto handoffBindingsDoc = knutil::WideToUtf8(
        LR"({"schema":"kndbgx.load-bindings.v1","bindings":[{"captureId":"other-capture","captureSha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","moduleBase":"0xffff800000001000","imageSize":"0x2000","loadedFileSha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}]})");
    knutil::ArtifactWriter handoffBindingsWriter;
    const bool handoffFiles = write(std::span(reinterpret_cast<const unsigned char *>(handoffBindingsDoc.data()), handoffBindingsDoc.size())) &&
        handoffBindingsWriter.Open(handoffBindings) &&
        handoffBindingsWriter.Write(std::span(reinterpret_cast<const unsigned char *>(handoffBindingsDoc.data()), handoffBindingsDoc.size())) &&
        handoffBindingsWriter.Commit() &&
        kncore::Results().Publish(L"handoff-mapper-fixture", handoffMapperFixture, L"") != nullptr &&
        kncore::Results().Publish(L"handoff-memory-fixture", handoffMemoryFixture, L"") != nullptr;
    const auto handoffBundle = handoffFiles
        ? kncmd::DispatchCommand(detached, L"driver-handoff handoff-mapper-fixture 0 \"" + handoffBindings + L"\" \"" + path + L"\"")
        : kncmd::CommandResult{};
    bool captureReadsExported = false;
    if (handoffFiles && handoffBundle.Data.Analysis.IsObject())
    {
        const auto document = handoffBundle.Data.Analysis.Get(L"idaHandoff");
        const auto ranges = document.Get(L"readRanges").Items();
        const auto handoffSources = document.Get(L"sources").Items();
        captureReadsExported = ranges.size() == 1 && ranges[0].Get(L"start").AsString(L"") == L"0xffff800000003000" &&
            ranges[0].Get(L"size").AsString(L"") == L"0x3" && !handoffSources.empty() &&
            handoffSources[0].Get(L"collection").AsString(L"") == L"!mapper";
    }
    check(captureReadsExported,
          "investigation.capture-reads-fill-an-unbound-candidate-and-its-source-collection");
    if (handoffFiles)
    {
        kncore::Result inventory;
        inventory.CommandId = L"lm";
        inventory.Stamp = handoffMapperFixture.Stamp;
        inventory.Collected.Complete = true;
        knjson::Value loaded;
        knjson::Parse(LR"({"kind":"Module","name":"test.sys","base":"0xffff800000001000","size":"8192","timestamp":"0x1"})", &loaded);
        inventory.Rows.Push(loaded);
        const auto digest = knutil::Sha256File(path).Digest;
        auto handoffFor = [&](const std::wstring &id)
        {
            auto item = bindingEntry;
            item.Set(L"captureId", knjson::Value(id));
            item.Set(L"captureSha256", knjson::Value(digest));
            item.Set(L"loadedFileSha256", knjson::Value(digest));
            auto entries = knjson::Value::MakeArray();
            entries.Push(item);
            auto input = bindingsDocument;
            input.Set(L"bindings", entries);
            knutil::ArtifactWriter writer;
            if (!writer.Open(handoffBindings, true) || !writer.WriteText(input.Write()) || !writer.Commit())
            {
                return kncmd::CommandResult{};
            }
            return kncmd::DispatchCommand(detached, L"driver-handoff handoff-mapper-fixture 0 \"" + handoffBindings + L"\" \"" +
                                                       path + L"\" \"" + path + L"\" /NOTE \"fixture note\"");
        };
        const auto published = kncore::Results().Publish(L"handoff-lm-fixture", inventory, L"");
        const auto unrelated = handoffFor(L"unrelated");
        check(published && unrelated.Data.State == Status::Partial && unrelated.Output.find(L"CaptureIdentityMismatch") != std::wstring::npos &&
                  unrelated.Data.Analysis.Get(L"idaHandoff").Get(L"file").IsNull(),
              "investigation.file-hash-with-wrong-capture-cannot-bind");
        const auto matched = handoffFor(L"handoff-mapper-fixture");
        const auto &doc = matched.Data.Analysis.Get(L"idaHandoff");
        check(matched.Ok && matched.Data.Collected.Complete && doc.Get(L"file").Get(L"rva").AsString(L"") == L"0x0" &&
                  doc.Get(L"note").AsString(L"") == L"fixture note" && doc.Get(L"sources").Items().size() == 2 &&
                  doc.Get(L"sources").Items()[1].Get(L"inputSha256").AsString(L"") == knutil::Sha256File(handoffBindings).Digest,
              "investigation.handoff-command-binds-exact-capture-file-note-and-input-digest");
        auto physical = handoffMemoryFixture;
        auto physicalRow = physical.Rows.Items().front();
        physicalRow.Set(L"addressSpace", knjson::Value(L"physical"));
        physical.Rows = knjson::Value::MakeArray();
        physical.Rows.Push(physicalRow);
        check(kncore::Results().Publish(L"handoff-physical-fixture", physical, L"") &&
                  kncmd::DispatchCommand(detached, L"driver-handoff handoff-physical-fixture 0 \"" + handoffBindings + L"\" \"" +
                                                       path + L"\"").Data.State == Status::InvalidInput,
              "investigation.physical-address-not-exported-as-virtual");
        DeleteFileW(handoffBindings.c_str());
        DeleteFileW(path.c_str());
    }
    check(kncmd::DispatchCommand(detached, L"driver-sessions missing.json").Data.State == Status::IOError,
          "investigation.session-plan-missing-file");
    std::map<std::wstring, std::wstring> handleInputs;
    const auto sessionPlan = [&](const std::wstring &before, const std::wstring &during, const std::wstring &after,
                                 const std::wstring &controlBefore, const std::wstring &controlDuring, const std::wstring &controlAfter)
    {
        auto entries = knjson::Value::MakeArray();
        auto addSession = [&](const wchar_t *role, const std::wstring &first, const std::wstring &middle, const std::wstring &last)
        {
            knjson::Value entry;
            knjson::Parse(LR"({"windowsBuild":"26100","gameVersion":"1","antiCheatVersion":"2","targetPid":"42","targetCreateTime":"99"})",
                          &entry);
            entry.Set(L"role", knjson::Value(role));
            auto phases = knjson::Value::MakeObject();
            auto addPhase = [&](const wchar_t *name, const std::wstring &input)
            {
                auto list = knjson::Value::MakeArray();
                if (!input.empty())
                {
                    list.Push(knjson::Value(L"snapshot:" + input));
                }
                if (std::wstring_view(role) == L"investigation" && handleInputs.contains(name))
                {
                    list.Push(knjson::Value(handleInputs.at(name)));
                }
                phases.Set(name, list);
            };
            addPhase(L"before", first);
            addPhase(L"during", middle);
            addPhase(L"after", last);
            entry.Set(L"phases", phases);
            entries.Push(entry);
        };
        addSession(L"control", controlBefore, controlDuring, controlAfter);
        addSession(L"investigation", before, during, after);
        auto doc = knjson::Value::MakeObject();
        doc.Set(L"schema", knjson::Value(L"kndbgx.session-compare.v1"));
        doc.Set(L"sessions", entries);
        knutil::ArtifactWriter writer;
        const auto planPath = path + L".sessions.json";
        if (!writer.Open(planPath) || !writer.WriteText(doc.Write()) || !writer.Commit())
        {
            return std::wstring();
        }
        const auto response = kncmd::DispatchCommand(detached, L"driver-sessions \"" + planPath + L"\"");
        DeleteFileW(planPath.c_str());
        return response.Output;
    };
    const auto noCaptures = sessionPlan(L"", L"", L"", L"", L"", L"");
    check(noCaptures.find(L"BaselineComparisonWithheld") != std::wstring::npos && noCaptures.find(L"NoSnapshotInput") != std::wstring::npos,
          "investigation.equal-versions-without-observations-are-not-a-baseline");
    std::vector<std::wstring> createdSnapshots;
    auto savePhase = [&](const wchar_t *id, const wchar_t *session, bool present, bool complete = true, bool unknownProcess = false)
    {
        kncore::Snapshot snapshot;
        const kncore::SessionStamp stamp{session, 1, 2, 3, 4};
        snapshot.Metadata.Set(L"schema", knjson::Value(L"kndbgx.snapshot.v2"));
        snapshot.Metadata.Set(L"target", stamp.ToJson());
        snapshot.Metadata.Set(L"targetStable", knjson::Value(true));
        kncore::Result modules;
        modules.Collected.Complete = complete;
        if (present)
        {
            knjson::Value module;
            knjson::Parse(LR"({"kind":"Module","name":"fixture","moduleIdentity":"test-image","size":"123"})", &module);
            modules.Rows.Push(module);
        }
        snapshot.Collections.emplace(L"modules", modules.ToJson());
        kncore::Result processes;
        processes.Stamp = stamp;
        processes.Collected.Complete = true;
        processes.Collected.Unknown = unknownProcess ? 1 : 0;
        knjson::Value owner;
        knjson::Parse(LR"({"kind":"Process","pid":"7","createTime":"123","eprocess":"0x1234"})", &owner);
        processes.Rows.Push(owner);
        snapshot.Collections.emplace(L"processes", processes.ToJson());
        auto directory = path + id;
        if (knutil::SaveSnapshot(directory, snapshot).State != Status::Success)
        {
            return std::wstring();
        }
        createdSnapshots.push_back(directory);
        return directory;
    };
    const auto absent = savePhase(L".absent", L"subject", false);
    const auto present = savePhase(L".present", L"subject", true);
    const auto ctrlAbsent = savePhase(L".control-empty", L"control", false);
    const auto ctrlPresent = savePhase(L".control-full", L"control", true);
    const auto offsetChange = sessionPlan(absent, present, present, ctrlAbsent, ctrlAbsent, ctrlPresent);
    const auto sameChange = sessionPlan(absent, present, present, ctrlAbsent, ctrlPresent, ctrlPresent);
    check(createdSnapshots.size() == 4 && offsetChange.find(L"BaselineComparisonAvailable") != std::wstring::npos &&
              offsetChange.find(LR"("repeatInControl":true)") == std::wstring::npos,
          "investigation.no-cross-phase-or-self-matches");
    check(sameChange.find(LR"("repeatInControl":true)") != std::wstring::npos,
          "investigation.same-image-and-transition-repeat");
    check(offsetChange.find(LR"("repeatInControl":false)") != std::wstring::npos,
          "investigation.complete-control-without-repeat-is-negative");
    const auto recycled = sessionPlan(absent, present, present, absent, present, present);
    check(recycled.find(L"BaselineComparisonWithheld") != std::wstring::npos &&
              recycled.find(L"SharedControlCapture") != std::wstring::npos &&
              recycled.find(LR"("repeatInControl":true)") == std::wstring::npos,
          "investigation.control-cannot-reuse-subject-captures");
    const auto incomplete = savePhase(L".control-incomplete", L"control", false, false);
    const auto unknownRepeat = sessionPlan(absent, present, present, ctrlAbsent, incomplete, ctrlPresent);
    check(unknownRepeat.find(L"SnapshotInputIncomplete") != std::wstring::npos &&
              unknownRepeat.find(LR"("repeatInControl":false)") == std::wstring::npos,
          "investigation.incomplete-control-cannot-disprove-repeat");
    kncore::Result handles;
    handles.CommandId = L"!handles";
    handles.Stamp = kncore::SessionStamp{L"subject", 1, 2, 3, 4};
    handles.Collected.Complete = true;
    knjson::Parse(LR"({"handleScope":{"ownerPid":"7","targetPid":"42"}})", &handles.Analysis);
    auto emptyHandles = handles;
    handles.Rows.Push(handleRow);
    auto otherTarget = handleRow;
    otherTarget.Set(L"targetPid", knjson::Value(L"77"));
    handles.Rows.Push(otherTarget);
    auto partialHandles = emptyHandles;
    partialHandles.State = Status::Partial;
    partialHandles.Collected.Complete = false;
    auto staleHandles = emptyHandles;
    ++staleHandles.Stamp.StopEpoch;
    auto filteredHandles = emptyHandles;
    knjson::Parse(LR"({"handleScope":{"ownerPid":"8","targetPid":"42"}})", &filteredHandles.Analysis);
    check(kncore::Results().Publish(L"session-handles", handles, L"") &&
              kncore::Results().Publish(L"session-empty", emptyHandles, L"") &&
              kncore::Results().Publish(L"session-partial", partialHandles, L"") &&
              kncore::Results().Publish(L"session-stale", staleHandles, L"") &&
              kncore::Results().Publish(L"session-filter", filteredHandles, L""),
          "investigation.handle-scope-fixtures-retained");
    handleInputs[L"before"] = L"session-handles";
    auto compareHandles = [&](const wchar_t *input)
    {
        handleInputs[L"during"] = input;
        handleInputs[L"after"] = input;
        return sessionPlan(absent, present, present, ctrlAbsent, ctrlPresent, ctrlPresent);
    };
    const auto removal = compareHandles(L"session-empty");
    check(removal.find(L"SessionHandleChange") != std::wstring::npos && removal.find(LR"("direction":"Removed")") != std::wstring::npos,
          "investigation.complete-same-scope-empty-phase-observes-removal");
    const auto unknownOwner = savePhase(L".unknown-owner", L"subject", false, true, true);
    const auto uncertain = sessionPlan(unknownOwner, present, present, ctrlAbsent, ctrlPresent, ctrlPresent);
    check(uncertain.find(L"MissingProcessInventory") != std::wstring::npos && uncertain.find(L"SessionHandleChange") == std::wstring::npos,
          "investigation.unknown-process-coverage-withholds-handle-removal");
    for (const auto &[input, reason] : {std::pair(L"session-partial", L"HandleInputIncomplete"),
                                        std::pair(L"session-stale", L"HandleStopMismatch"),
                                        std::pair(L"session-filter", L"HandleScopeMismatch")})
    {
        const auto output = compareHandles(input);
        check(output.find(reason) != std::wstring::npos && output.find(L"SessionHandleChange") == std::wstring::npos,
              "investigation.partial-stale-or-differently-filtered-handles-are-not-removals");
    }
    for (const auto &directory : createdSnapshots)
    {
        for (const auto *leaf : {L"processes.jsonl", L"modules.jsonl", L"manifest.json", L"checksums.json"})
        {
            DeleteFileW((directory + L"\\" + leaf).c_str());
        }
        RemoveDirectoryW(directory.c_str());
    }
}
} // namespace knself
