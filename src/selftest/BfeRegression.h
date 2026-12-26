#pragma once

#include "CollectorRegression.h"
#include "WfpRegression.h"
#include "../core/BfeResources.h"
#include "../core/Epochs.h"
#include "../engine/BfeTranslation.h"

namespace knself
{
template <typename Check> void RunBfeRegression(Check check)
{
    using namespace kncore;
    const TargetArchitecture architecture{0x8664, 8, 48, {}};
    for (const auto bits : {48u, 57u})
    {
        const TargetArchitecture mode{0x8664, 8, bits, {}};
        const uint64_t root = bits == 57 ? 0xb000 : 0x1000;
        const uint64_t otherRoot = bits == 57 ? 0xc000 : 0x5000;
        ByteFixture memory;
        for (const auto page : {0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000, 0x9000, 0xb000, 0xc000})
        {
            memory.Text(page, {}, 4096);
        }
        for (const auto [slot, value] : {std::pair{0x1000, 0x2003}, {0x2000, 0x3003}, {0x3000, 0x4003},
             {0x4080, 0x8003}, {0x5000, 0x6003}, {0x6000, 0x7003}, {0x7000, 0x9003}, {0x9080, 0xa003},
             {0xb000, 0x1003}, {0xc000, 0x5003}})
        {
            memory.Put(slot, value);
        }
        size_t native = 0;
        const auto currentStop = []()
        {
            return true;
        };
        const auto noStop = []()
        {
            return false;
        };
        const auto fallback = [&](uint64_t) -> std::optional<uint64_t>
        {
            ++native;
            return 0xd000;
        };
        WalkBudget budget;
        knengine::BfeTranslation translation(memory, mode, budget, true, currentStop, fallback);
        check(translation.Address(0x10023, root) == uint64_t(0x8023) && native == 0,
              "bfe.translation-direct-address-and-offset");
        check(memory.LargestRead == 64, "bfe.translation-bounds-remote-table-prefetch");
        const auto firstReads = memory.Reads;
        check(translation.Address(0x10025, root) == uint64_t(0x8025) && memory.Reads == firstReads,
              "bfe.translation-reuses-physical-tables-within-a-walk");
        check(translation.Address(0x10023, otherRoot) == uint64_t(0xa023),
              "bfe.translation-same-va-keeps-process-dtb");
        for (const auto size : {uint64_t(0x200000), uint64_t(0x40000000)})
        {
            auto large = memory;
            large.Put(size == 0x200000 ? 0x3000 : 0x2000, size | 0x83);
            WalkBudget largeBudget;
            knengine::BfeTranslation walk(large, mode, largeBudget, true, currentStop, fallback);
            check(walk.Address(0x10023, root) == size + 0x10023, "bfe.translation-large-pages");
        }
        ByteFixture sparse;
        for (const auto &[address, value] : memory.Bytes)
        {
            if ((address & 4095) < 8 || ((address & ~uint64_t(4095)) == 0x4000 && (address & 4095) >= 0x80 && (address & 4095) < 0x88))
            {
                sparse.Bytes[address] = value;
            }
        }
        WalkBudget sparseBudget;
        knengine::BfeTranslation sparseWalk(sparse, mode, sparseBudget, true, currentStop, fallback);
        check(sparseWalk.Address(0x10023, root) == uint64_t(0x8023) && native == 0,
              "bfe.translation-sparse-tables-retain-exact-slot-fallback");
        auto paged = memory;
        paged.Put(0x4080, 0x8800);
        WalkBudget pagedBudget;
        knengine::BfeTranslation pagedWalk(paged, mode, pagedBudget, true, currentStop, fallback);
        check(pagedWalk.Address(0x10000, root) == uint64_t(0xd000) && native == 1,
              "bfe.translation-nonpresent-pte-keeps-engine-handling");
        WalkBudget liveBudget;
        const auto reads = memory.Reads;
        knengine::BfeTranslation live(memory, mode, liveBudget, false, noStop, fallback);
        check(live.Address(0x10000, root) == uint64_t(0xd000) && memory.Reads == reads && native == 2,
              "bfe.translation-live-target-uses-engine-only");
        WalkBudget expired;
        expired.StartTraversal(std::chrono::steady_clock::now(), std::chrono::seconds(-1));
        knengine::BfeTranslation stale(memory, mode, expired, true, currentStop, fallback);
        check(!stale.Address(0x10000, root) && memory.Reads == reads && native == 2,
              "bfe.translation-expired-budget-does-no-io");
        WalkBudget changed;
        bool current = true;
        memory.BeforeRead = [&]()
        {
            current = false;
        };
        const auto unchanged = [&]()
        {
            return current;
        };
        knengine::BfeTranslation switched(memory, mode, changed, true, unchanged, fallback);
        check(!switched.Address(0x10000, root) && changed.Report.State == Status::StaleContext && native == 2,
              "bfe.translation-discards-result-if-stop-changes-during-read");
        memory.BeforeRead = {};
        const auto changedReads = memory.Reads;
        check(!switched.Address(0x10000, root) && memory.Reads == changedReads && native == 2,
              "bfe.translation-stale-context-cannot-retry-or-fallback");
        for (const auto state : {Status::Cancelled, Status::StaleContext, Status::InternalFault})
        {
            TerminalReadFixture failure(memory, state, 1);
            WalkBudget failed;
            knengine::BfeTranslation stopped(failure, mode, failed, true, currentStop, fallback);
            check(!stopped.Address(0x10000, root) && failed.Report.State == state && failure.Requests == 1 && native == 2,
                  "bfe.translation-terminal-table-read-never-falls-back");
        }
    }
    {
        ProcessRow row{0xffffa00000001000, 3032, L"svchost.exe", 0x8000, 100, true, true, true, true};
        const auto identity = [](const ProcessRow &process)
        {
            return BfeLoaderExclusions::Identity(process, 0x600000);
        };
        const auto key = identity(row);
        BfeLoaderExclusions hosts;
        PolicyStoreModules modules;
        hosts.Record(key, 0, nullptr);
        check(hosts.Contains(key, false) && !hosts.Contains(key, true),
              "bfe.loader-narrow-probe-cannot-satisfy-policy-lookup");
        hosts.Record(key, 0, &modules);
        check(hosts.Contains(key, true) && hosts.Contains(key, false) && !hosts.Contains(std::nullopt, false),
              "bfe.loader-complete-policy-negative-covers-both-scopes");
        for (const auto field : {&ProcessRow::Pid, &ProcessRow::Eprocess, &ProcessRow::DirectoryTableBase, &ProcessRow::CreateTime})
        {
            auto other = row;
            ++(other.*field);
            check(!hosts.Contains(identity(other), false), "bfe.loader-guards-process-reuse");
        }
        for (const auto field : {&ProcessRow::PidKnown, &ProcessRow::ImageKnown, &ProcessRow::DtbKnown, &ProcessRow::CreateTimeKnown})
        {
            auto incomplete = row;
            incomplete.*field = false;
            check(!identity(incomplete), "bfe.loader-needs-complete-process-identity");
        }
        row.Image = L"services.exe";
        check(!identity(row), "bfe.loader-requires-service-host-image");
        row.Image = L"svchost.exe";
        check(!hosts.Contains(BfeLoaderExclusions::Identity(row, 0x610000), false) &&
              !BfeLoaderExclusions::Identity(row, 0), "bfe.loader-guards-peb-change");
        SessionStamp stamp;
        stamp.SessionId = L"guest";
        EpochValue<BfeLoaderExclusions> cache;
        cache.Set(hosts, stamp);
        check(cache.Get(stamp) && cache.Get(stamp)->Contains(key, true), "bfe.loader-exact-stamp-match");
        for (const auto field : {&SessionStamp::TargetGeneration, &SessionStamp::StopEpoch, &SessionStamp::ContextGeneration,
                                 &SessionStamp::SymbolGeneration})
        {
            auto changed = stamp;
            ++(changed.*field);
            check(!cache.Get(changed), "bfe.loader-stale-epoch-rejected");
        }
        for (const auto hints : {PolicyStoreModules{false, false, false}, PolicyStoreModules{true, true, false},
                                 PolicyStoreModules{true, false, true}})
        {
            hosts.Record(key, 0, &modules);
            hosts.Record(key, 0, &hints);
            check(!hosts.Contains(key, false), "bfe.loader-gaps-and-policy-owners-never-skipped");
        }
        hosts.Record(key, 0, &modules);
        hosts.Record(key, std::nullopt, &modules);
        check(!hosts.Contains(key, false), "bfe.loader-failed-probe-evicts-negative");
        hosts.Record(key, 0x100000, &modules);
        check(!hosts.Contains(key, false), "bfe.loader-always-rechecks-bfe-host");
        for (size_t i = 0; i < 257; ++i)
        {
            ++row.Pid;
            hosts.Record(identity(row), 0, &modules);
        }
        check(!hosts.Contains(identity(row), true), "bfe.loader-negative-cache-is-bounded");
    }
    {
        using namespace std::chrono;
        WalkBudget budget;
        BfeDiscoveryWindow discovery(budget);
        const auto start = budget.Deadline;
        check(discovery.CompleteProbe(seconds(20)) && discovery.CompleteProbe(seconds(30)) &&
              budget.Deadline == start + seconds(30), "bfe.loader-translation-time-counted-once");
        check(discovery.CompleteProbe(hours(1)) && budget.Deadline == start + seconds(180),
              "bfe.loader-translation-time-has-an-absolute-cap");
        const auto before = steady_clock::now();
        check(discovery.BeginTables() && budget.Deadline >= before + seconds(180) &&
              budget.Deadline <= steady_clock::now() + seconds(180),
              "bfe.verified-image-starts-one-independent-table-walk");
        const auto fixed = budget.Deadline;
        check(!discovery.BeginTables() && !discovery.CompleteProbe(seconds(60)) && budget.Deadline == fixed,
              "bfe.table-deadline-cannot-be-renewed");
        WalkBudget expired;
        BfeDiscoveryWindow stale(expired);
        expired.Deadline = steady_clock::now() - seconds(1);
        check(!stale.CompleteProbe(minutes(1)) && !stale.BeginTables() && expired.Stopped &&
              expired.Report.State == Status::Partial, "bfe.expired-probe-cannot-extend-discovery");
        WalkBudget cancelled;
        BfeDiscoveryWindow interrupted(cancelled);
        cancelled.Cancelled = []()
        {
            return true;
        };
        check(!interrupted.CompleteProbe(minutes(1)) && !interrupted.BeginTables() && cancelled.Stopped &&
              cancelled.Report.State == Status::Cancelled, "bfe.cancelled-probe-cannot-enter-tables");
    }
    for (const auto status : {Status::Cancelled, Status::StaleContext, Status::InternalFault})
    {
        WfpTerminalReader physical;
        physical.State = status;
        BfeProcessReader memory(physical, [](uint64_t) -> std::optional<uint64_t>
        {
            return 0x8000;
        });
        WalkBudget bytesBudget;
        BfeReader bytesRead(memory, bytesBudget);
        check(!bytesRead.Bytes(0x10000, 8) && bytesBudget.Stopped && bytesBudget.Report.State == status &&
              !bytesRead.Bytes(0x10008, 8) && physical.Reads == 1,
              "bfe.physical-terminal-read-preserves-status-and-stops");
        WalkBudget textBudget;
        BfeReader textRead(memory, textBudget);
        check(textRead.Text(0x10000).Get(L"value").IsNull() && textBudget.Stopped && textBudget.Report.State == status,
              "bfe.terminal-read-cannot-publish-a-string");
    }
    {
        ByteFixture physical;
        physical.Put(0x8ffe, 0x2211, 2);
        physical.Put(0xc000, 0x4433, 2);
        physical.Put(0x9ffe, 0x6655, 2);
        const auto translate = [](uint64_t address) -> std::optional<uint64_t>
        {
            return address == 0x10000 ? 0x8000 : address == 0x11000 ? 0xc000 : std::optional<uint64_t>{};
        };
        BfeProcessReader first(physical, translate);
        const auto bytes = first.Read(AddressSpace::Virtual, 0x10ffe, 4);
        check(ExactBytes(bytes, 4) && WfpInteger(bytes.Bytes, 0, 4) == 0x44332211, "bfe.user-read-crosses-noncontiguous-physical-pages");
        BfeProcessReader second(physical, [](uint64_t) -> std::optional<uint64_t>
        {
            return 0x9000;
        });
        check(WfpInteger(second.Read(AddressSpace::Virtual, 0x10ffe, 2).Bytes, 0, 2) == 0x6655,
              "bfe.user-translations-are-process-scoped");
        check(!ExactBytes(first.Read(AddressSpace::Virtual, 0x12000, 2), 2), "bfe.unmapped-user-page-not-fabricated");
    }
    {
        ByteFixture physical;
        physical.Text(0x8000, {}, 2048);
        physical.Put(0x8010, 42);
        physical.Put(0x8040, 56);
        BfeProcessReader pages(physical, [](uint64_t) -> std::optional<uint64_t>
        {
            return 0x8000;
        });
        pages.GroupReads = true;
        WalkBudget budget;
        BfeReader read(pages, budget);
        check(read.Integer(0x10010) == 42ULL && read.Integer(0x10040) == 56ULL &&
              read.Integer(0x10010) == 42ULL && physical.Reads == 2 && pages.BlockHits == 2,
              "bfe.dense-block-reuse-bounded-to-one-process");
        physical.Put(0x8010, 99);
        read.BeforeRecheck();
        check(read.Integer(0x10010) == 99ULL && physical.Reads == 3,
              "bfe.recheck-bypasses-the-inventory-cache");
        physical.Bytes.erase(0x8070);
        check(read.Integer(0x10040) == 56ULL && physical.Reads == 5 && !budget.Stopped,
              "bfe.sparse-block-retries-only-requested-range");
        WfpTerminalReader fault;
        fault.Fallback = &physical;
        fault.FailAt = 0x8000;
        fault.State = Status::StaleContext;
        BfeProcessReader stale(fault, [](uint64_t) -> std::optional<uint64_t>
        {
            return 0x8000;
        });
        stale.GroupReads = true;
        WalkBudget failed;
        BfeReader mustStop(stale, failed);
        check(mustStop.Integer(0x10010) == 99ULL && !mustStop.Integer(0x10040) &&
              fault.Reads == 2 && failed.Report.State == Status::StaleContext,
              "bfe.terminal-block-failure-never-retries");
    }
    constexpr uint64_t module = 0x1000000, manager = 0x100000, directory = 0x200000, object = 0x300000;
    constexpr uint64_t value = 0x400000, text = 0x500000;
    {
        // Exact 28000.3501 PE headers, CodeView and reviewed read-only layout windows.
        ByteFixture memory;
        const auto put = [&](uint64_t offset, const char *hex)
        {
            const auto nibble = [](char c)
            {
                return c <= '9' ? c - '0' : c - 'a' + 10;
            };
            for (size_t i = 0; i < std::strlen(hex) / 2; ++i)
            {
                memory.Put(module + offset + i, (nibble(hex[i * 2]) << 4) | nibble(hex[i * 2 + 1]), 1);
            }
        };
        put(0x0, "4d5a90000300000004000000ffff0000b800000000000000400000000000000000000000000000000000000000000000000000000000000000000000080100000e1fba0e00b409cd21b8014ccd21546869732070726f6772616d2063616e6e6f742062652072756e20696e20444f53206d6f64652e0d0d0a240000000000000026d7eae762b684b462b684b462b684b46bce17b43eb684b462b684b463b684b4fd3b80b569b684b4fd3b87b567b684b4fd3b81b575b684b462b685b40eb384b4fd3b85b561b684b4fd3b84b563b684b4fd3b79b463b684b4fd3b8cb514b684b4fd3b7bb463b684b4fd3b86b563b684b45269636862b684b400000000000000000000000000000000504500006486080019e495e20000000000000000f00022200b020e3300e008000070070000000000f0df050000100000000000800100000000100000001000000a0000000a0000000a00000000000000006010000010000079631000030060410000040000000000001000000000000000001000000000000010000000000000000000001000000010a30e00b8000000c8a30e00c003000000001000d818000000700f0014790000000000000000000000201000b8380000e0240e0070000000000000000000000000000000000000000000000000000000b0410b00480100000000000000000000f8420b00200b0000009a0e00c0010000000000000000000000000000000000002e74657874000000a6cc08000010000000d008000010000000000000000000000000000020000060666f74686b0000000010000000e008000010000000e00800000000000000000000000000200000602e7264617461000026e3050000f0080000f0050000f00800000000000000000000000000400000402e646174610000009082000000e00e000040000000e00e00000000000000000000000000400000c02e706461746100001479000000700f000080000000200f00000000000000000000000000400000402e646964617400006801000000f00f000010000000a00f00000000000000000000000000400000c02e72737263000000d8180000000010000020000000b00f00000000000000000000000000400000402e72656c6f63000010390000002010000040000000d00f00000000000000000000000000400000420000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
        put(0xe24e0, "0000000019e495e20000000002000000200000001c2c0e001c2c0e000000000019e495e2000000000d0000003c0500003c2c0e003c2c0e000000000019e495e2000000001000000024000000a0310e00a0310e000000000019e495e2000000001400000004000000c4310e00c4310e00");
        put(0xe2c1c, "5253445355a3cfbc36ac1621c42f9be59f4a6055010000006266652e70646200");
        put(0x30409, "488b1de81d0c00");
        put(0x30418, "4869f898010000");
        put(0x30485, "498d8f20010000");
        put(0x304a0, "488d58d8");
        put(0x304b3, "f647e008");
        put(0x1cc6f, "488b3582550d00");
        put(0x1cc7e, "4869d898010000");
        put(0x1ccc1, "498d8ff0000000");
        put(0x1cce9, "488d5ef0");
        put(0x1cd20, "488d8e80000000");
        put(0x33df0, "488b01c3");
        put(0x34330, "488bc1c3");
        put(0x30170, "488b01488b80b0000000c3");
        WalkBudget budget;
        BfeReader read(memory, budget);
        check(VerifyBfeImage(read, module) && read.Build3501 && read.ManagerRva() == 0xf21f8,
              "bfe.3501-exact-image-codeview-and-layout-control");
        std::vector<unsigned char> file(0x106000);
        for (const auto &[address, byte] : memory.Bytes)
        {
            file.at(address - module) = byte;
        }
        SpanReader image(file);
        for (const auto offset : {0u, 0xe24e0u, 0xe2c1cu, 0x30418u})
        {
            auto missing = memory;
            const auto page = module + (offset & ~0xfffu);
            missing.Bytes.erase(missing.Bytes.lower_bound(page), missing.Bytes.lower_bound(page + 4096));
            BfeIdentitySource source(missing, module, [&]()
            {
                return &image;
            });
            WalkBudget verify;
            BfeReader reader(source, verify);
            check(VerifyBfeImage(reader, module) && reader.Build3501 && !verify.Stopped &&
                  source.SectionReads && !source.MissingRva, "bfe.section-identity-fills-only-missing-pages");
        }
        {
            auto sparse = memory;
            sparse.Bytes.erase(module + 0x30418);
            BfeIdentitySource source(sparse, module, [&]()
            {
                return &image;
            });
            WalkBudget verify;
            BfeReader reader(source, verify);
            check(!VerifyBfeImage(reader, module) && !source.SectionReads && source.MissingRva == 0x30418ULL &&
                  verify.Report.Collected.Unreadable == 1, "bfe.section-identity-preserves-partial-reads");
        }
        {
            ByteFixture absent;
            BfeIdentitySource source(absent, module, []() -> ByteReader *
            {
                return nullptr;
            });
            WalkBudget verify;
            BfeReader reader(source, verify);
            check(!VerifyBfeImage(reader, module) && !source.SectionReads && source.MissingRva == 0ULL &&
                  verify.Report.State == Status::Partial, "bfe.section-identity-requires-same-file");
            BfeIdentitySource interrupted(absent, module, [&]() -> ByteReader *
            {
                verify.Stop(Status::Cancelled, L"Cancelled");
                return nullptr;
            });
            verify = {};
            BfeReader stopped(interrupted, verify);
            check(!VerifyBfeImage(stopped, module) && verify.Report.State == Status::Cancelled &&
                  !verify.Report.Collected.Unreadable, "bfe.section-identity-preserves-cancellation");
        }
        memory.Put(module + 0x30418, 0x90, 1);
        WalkBudget corruptBudget;
        BfeIdentitySource preserved(memory, module, [&]()
        {
            return &image;
        });
        BfeReader corrupt(preserved, corruptBudget);
        check(!VerifyBfeImage(corrupt, module) && corruptBudget.Report.Collected.StopReason == L"BfeCodeProfileMismatch",
              "bfe.3501-changed-layout-code-is-rejected");
        memory.Put(module + 0x30418, 0x48, 1);
        memory.Put(module + 0x110, 0, 4);
        WalkBudget unknownBudget;
        BfeReader unknown(memory, unknownBudget);
        check(!VerifyBfeImage(unknown, module) && !unknown.Build3501,
              "bfe.3501-mismatched-image-cannot-select-layout");
    }
    const auto wide = [](ByteFixture &memory, uint64_t address, const std::wstring &s)
    {
        for (size_t i = 0; i <= s.size(); ++i)
        {
            memory.Put(address + i * 2, i < s.size() ? s[i] : 0, 2);
        }
    };
    const auto fixture = [&](unsigned type, uint64_t delta = 0)
    {
        ByteFixture memory;
        const auto tableDirectory = directory + delta;
        const auto tableObject = object + delta;
        const auto tableValue = value + delta;
        const auto tableText = text + delta;
        const auto descriptor = manager + type * 0x198;
        memory.Text(descriptor, {}, 0x118);
        memory.Put(descriptor, 1, 4);
        memory.Put(descriptor + 8, type, 4);
        memory.Put(descriptor + 0x70, module + 0x3c1c0);
        memory.Put(descriptor + 0x78, module + 0x3b5e0);
        memory.Put(descriptor + 0xf8, 128, 4);
        memory.Put(descriptor + 0x100, 127, 4);
        memory.Put(descriptor + 0x104, 1, 4);
        memory.Put(descriptor + 0x108, 1, 4);
        memory.Put(descriptor + 0x110, tableDirectory);
        for (unsigned i = 0; i < 128; ++i)
        {
            memory.Put(tableDirectory + i * 16, tableDirectory + i * 16);
            memory.Put(tableDirectory + i * 16 + 8, tableDirectory + i * 16);
        }
        memory.Put(tableDirectory, tableObject + 0x10);
        memory.Put(tableDirectory + 8, tableObject + 0x10);
        memory.Text(tableObject, {}, 0x98);
        memory.Put(tableObject, descriptor);
        memory.Put(tableObject + 8, 0x71, 4);
        memory.Put(tableObject + 0x10, tableDirectory);
        memory.Put(tableObject + 0x18, tableDirectory);
        memory.Put(tableObject + 0x20, type + 1);
        memory.Put(tableObject + 0x90, tableValue);
        memory.Text(tableValue, {}, 0xc8);
        memory.Put(tableValue, type + 1, 4);
        memory.Put(tableValue + 0x10, tableText);
        wide(memory, tableText, L"Target name");
        if (type == 2)
        {
            memory.Put(tableValue + 0x40, 80, 2);
        }
        if (type == 3)
        {
            memory.Put(tableValue + 0x40, 12, 2);
        }
        if (type == 4)
        {
            memory.Put(tableValue + 0x50, 7, 4);
        }
        if (type == 5)
        {
            memory.Put(tableValue + 0xb0, 0x20000000000001ULL);
            memory.Put(tableValue + 0x40, 4, 4);
            memory.Put(tableValue + 0x50, 3, 4);
            memory.Put(tableValue + 0x80, 0x1002, 4);
        }
        return memory;
    };
    {
        ByteFixture combined;
        for (const auto type : {0u, 2u, 3u, 4u, 5u})
        {
            auto table = fixture(type, type * 4096);
            combined.Bytes.merge(table.Bytes);
        }
        combined.Put(value + 5 * 4096 + 0x28, value);
        combined.Bytes.erase(text + 3 * 4096);
        const std::array<std::wstring, 5> kinds{L"filters", L"callouts", L"providers", L"sublayers", L"layers"};
        auto runtime = knjson::Value::MakeArray();
        auto filter = knjson::Value::MakeObject();
        filter.Set(L"kind", knjson::Value(L"filters"));
        filter.Set(L"filterId", knjson::Value(std::to_wstring(0x20000000000001ULL)));
        runtime.Push(filter);
        for (unsigned mask = 0; mask < 32; ++mask)
        {
            WfpSelection selection;
            for (unsigned bit = 0; bit < kinds.size(); ++bit)
            {
                if (((mask ? mask : 1u) & (1u << bit)) != 0)
                {
                    selection.Kinds.insert(kinds[bit]);
                }
            }
            WalkBudget budget;
            BfeReader read(combined, budget);
            std::vector<BfeRecord> rows;
            const bool layers = selection.Kinds.contains(L"layers");
            const bool ok = ReadSelectedBfeTables(read, architecture, module, manager, selection, runtime, rows);
            check(ok && budget.Report.Collected.Unknown == (layers ? 1u : 0u) &&
                  read.MissingPages.size() == (layers ? 1u : 0u) && read.MissingPages.contains(text + 3 * 4096) == layers,
                  "bfe.unreadable-layer-name-only-affects-published-layers");
            check(std::is_sorted(rows.begin(), rows.end(), [](const BfeRecord &left, const BfeRecord &right)
            {
                return left.Type < right.Type;
            }), "bfe.join-discovery-preserves-table-order");
            if (selection.Kinds.contains(L"filters"))
            {
                check(rows.size() >= 4 && rows[0].Type == 0 && rows[1].Type == 2 &&
                      rows[0].Row.Get(L"name").AsString(L"") == L"Target name" &&
                      rows[1].Row.Get(L"name").AsString(L"") == L"Target name",
                      "bfe.filter-joins-still-read-provider-and-sublayer-names");
            }
            WalkBudget resolve;
            ResourceMemory memory(combined, architecture, resolve);
            auto analysis = knjson::Value::MakeObject();
            const BfeResourceScope scope(selection, runtime, rows);
            ResolveBfeResources(memory, {}, {}, rows, analysis, &scope);
            check(analysis.Get(L"displayComplete").AsBool(layers) == !layers &&
                  analysis.Get(L"localizationComplete").AsBool(layers) == !layers,
                  "bfe.unreadable-selected-text-prevents-complete-display");
        }
    }
    std::vector<BfeRecord> records;
    for (const auto status : {Status::Cancelled, Status::StaleContext, Status::InternalFault})
    {
        auto memory = fixture(0);
        WfpTerminalReader fault;
        fault.State = status;
        fault.Fallback = &memory;
        fault.FailAt = text;
        WalkBudget budget;
        BfeReader read(fault, budget);
        read.RecordUnits = 2 * 1024 * 1024;
        std::vector<BfeRecord> rows;
        check(!ReadBfeTable(read, architecture, module, manager, 0, rows) && rows.empty() && budget.Report.State == status,
              "bfe.text-read-terminal-status-survives-record-budget");
    }
    for (const auto type : {0u, 2u, 3u, 4u, 5u})
    {
        auto memory = fixture(type);
        WalkBudget budget;
        BfeReader read(memory, budget);
        check(ReadBfeTable(read, architecture, module, manager, type, records), "bfe.table-public-schema-decoded");
        check(memory.Reads <= 10 && memory.LargestRead == 128 * 16,
              "bfe.contiguous-bucket-heads-use-one-bounded-read");
        check(records.back().Row.Get(L"name").AsString(L"") == L"Target name" &&
              records.back().Row.Get(L"description").IsNull() &&
              records.back().Row.Get(L"descriptionState").AsString(L"") == L"Absent", "bfe.target-text-and-null-description");
    }
    for (const auto mode : {0, 1, 2, 3, 4, 5, 6})
    {
        auto memory = fixture(0);
        if (mode == 0)
        {
            memory.Put(object + 0x18, 0);
        }
        else if (mode == 1)
        {
            memory.Put(object, manager + 0x198);
        }
        else if (mode == 2)
        {
            memory.Put(manager + 0x104, 2, 4);
        }
        else if (mode == 3)
        {
            memory.Put(manager + 0x10c, 1, 4);
        }
        else if (mode == 4)
        {
            memory.Put(object + 0x90, 0xffff800000000000ULL);
        }
        else if (mode == 5)
        {
            memory.Put(object + 0x10, object + 0x10);
        }
        else
        {
            memory.Put(manager + 0x78, module + 0x3b5e1);
        }
        WalkBudget budget;
        BfeReader read(memory, budget);
        std::vector<BfeRecord> rows;
        check(!ReadBfeTable(read, architecture, module, manager, 0, rows) && budget.Report.State == Status::Partial,
              "bfe.corrupt-table-is-not-complete");
    }
    {
        auto memory = fixture(0);
        memory.Put(object + 8, 8, 4);
        memory.Bytes.erase(object + 0x90);
        WalkBudget budget;
        BfeReader read(memory, budget);
        std::vector<BfeRecord> rows;
        check(!ReadBfeTable(read, architecture, module, manager, 0, rows), "bfe.short-object-header-rejected");
        memory.Put(object + 0x90, 0);
        WalkBudget retry;
        BfeReader again(memory, retry);
        check(ReadBfeTable(again, architecture, module, manager, 0, rows) && rows.empty(), "bfe.deleted-object-not-dereferenced");
    }
    {
        ByteFixture memory;
        wide(memory, text, L"");
        wide(memory, text + 0x100, L"@bfe.dll,-522");
        wide(memory, text + 0x200, std::wstring(1, wchar_t(0xd800)));
        wide(memory, text + 0x300, std::wstring(1, wchar_t(0xdc00)));
        wide(memory, text + 0x400, std::wstring(1, wchar_t(0xd83d)) + wchar_t(0xde00));
        WalkBudget budget;
        BfeReader read(memory, budget);
        check(read.Text(text).Get(L"state").AsString(L"") == L"Empty", "bfe.empty-text-differs-from-absent");
        check(read.Text(text + 0x100).Get(L"state").AsString(L"") == L"IndirectResource", "bfe-resource-reference-not-host-localized");
        check(read.Text(text + 0x200).Get(L"state").AsString(L"") == L"InvalidUtf16" &&
              read.Text(text + 0x300).Get(L"state").AsString(L"") == L"InvalidUtf16", "bfe.invalid-surrogates-rejected");
        check(read.Text(text + 0x400).Get(L"value").AsString(L"").size() == 2, "bfe.surrogate-pair-preserved");
        check(read.Text(text + 0x500).Get(L"value").IsNull(), "bfe.unreadable-is-not-empty");
        const auto reads = memory.Reads;
        check(!read.Bytes(0xffff800000000000ULL, 8) && memory.Reads == reads, "bfe.user-reader-rejects-kernel-address");
    }
    {
        auto memory = fixture(0);
        WalkBudget budget;
        BfeReader read(memory, budget);
        read.RecordUnits = 2 * 1024 * 1024;
        std::vector<BfeRecord> rows;
        check(!ReadBfeTable(read, architecture, module, manager, 0, rows) && rows.empty() &&
              budget.Report.Collected.StopReason == L"BfeRecordBudget", "bfe.aggregate-output-budget-before-retention");
    }
    {
        auto memory = fixture(0);
        WalkBudget budget;
        BfeReader read(memory, budget);
        std::vector<BfeRecord> rows;
        memory.BeforeRead = [&]()
        {
            // Change the descriptor only after the visible object has been collected.
            if (!rows.empty())
            {
                memory.Put(manager + 0x104, 2, 4);
            }
        };
        check(!ReadBfeTable(read, architecture, module, manager, 0, rows) &&
              budget.Report.Collected.StopReason == L"BfeTableChangedOrCountMismatch", "bfe.detects-root-change-after-enumeration");
    }
    {
        auto row = knjson::Value::MakeObject();
        row.Set(L"kind", knjson::Value(L"filters"));
        row.Set(L"filterId", knjson::Value(L"9007199254740993"));
        row.Set(L"action", knjson::Value(Hex(0x1002)));
        row.Set(L"conditionCount", knjson::Value(L"0"));
        row.Set(L"layerId", knjson::Value(L"12"));
        row.Set(L"subLayerWeight", knjson::Value(L"80"));
        check(EnrichBfeRow(row, records, true) && row.Get(L"managementState").AsString(L"") == L"Matched" &&
              row.Get(L"subLayerName").AsString(L"") == L"Target name" && row.Get(L"subLayerWeight").AsString(L"") == L"80",
              "bfe.join-exact-64bit-id-layer-action-sublayer");
        row.Set(L"action", knjson::Value(Hex(0x1001)));
        check(!EnrichBfeRow(row, records, true) && row.Get(L"managementState").AsString(L"") == L"RuntimeIdentityMismatch",
              "bfe.action-mismatch-rejected");
        auto absent = knjson::Value::MakeObject();
        absent.Set(L"kind", knjson::Value(L"callouts"));
        absent.Set(L"calloutId", knjson::Value(L"99"));
        check(EnrichBfeRow(absent, records, true) && absent.Get(L"managementState").AsString(L"") == L"NotPresentInBfe",
              "bfe.registration-only-not-fabricated");
        EnrichBfeRow(absent, records, false);
        check(absent.Get(L"managementState").AsString(L"") == L"Unavailable", "bfe.incomplete-table-not-absence");
        auto callout = knjson::Value::MakeObject();
        callout.Set(L"kind", knjson::Value(L"callouts"));
        callout.Set(L"calloutId", knjson::Value(L"7"));
        callout.Set(L"calloutKey", knjson::Value(records[3].Key));
        check(EnrichBfeRow(callout, records, true) && callout.Get(L"key").IsNull() &&
              callout.Get(L"calloutKey").AsString(L"") == records[3].Key, "bfe.callout-keeps-one-guid-column");
    }
    {
        auto memory = fixture(0);
        WalkBudget budget;
        budget.Cancelled = []()
        {
            return true;
        };
        BfeReader read(memory, budget);
        check(!VerifyBfeImage(read, module) && budget.Report.State == Status::Cancelled && memory.Reads == 0,
              "bfe.profile-preserves-cancellation");
    }
    {
        ByteFixture memory;
        constexpr uint64_t peb = 0x600000, ldr = 0x610000, entry = 0x620000;
        memory.Put(peb + 0x18, ldr);
        memory.Put(ldr + 0x10, entry);
        memory.Put(ldr + 0x18, entry);
        memory.Text(entry, {}, 0x68);
        memory.Put(entry, ldr + 0x10);
        memory.Put(entry + 8, ldr + 0x10);
        memory.Put(entry + 0x30, module);
        memory.Put(entry + 0x58, 14, 2);
        memory.Put(entry + 0x5a, 16, 2);
        memory.Put(entry + 0x60, text);
        wide(memory, text, L"bfe.dll");
        WalkBudget budget;
        BfeReader read(memory, budget);
        check(FindBfeModule(read, peb) == module, "bfe.discovers-loaded-user-module");
        for (const auto address : {entry + 0x5a, entry + 0x30})
        {
            auto invalid = memory;
            invalid.Put(address, 0, address == entry + 0x5a ? 2 : 8);
            WalkBudget failed;
            BfeReader malformed(invalid, failed);
            check(!FindBfeModule(malformed, peb) && failed.Stopped && failed.Report.State == Status::Partial,
                  "bfe.loader-malformed-name-or-base-is-not-a-negative");
        }
        memory.Put(entry + 0x58, 24, 2);
        memory.Put(entry + 0x5a, 26, 2);
        PolicyStoreModules absent;
        check(FindBfeModule(read, peb, &absent) == 0 && !absent.Complete && !budget.Stopped,
              "bfe.optional-name-miss-does-not-break-discovery");
        wide(memory, text, L"PolStore.DLL");
        PolicyStoreModules store;
        check(FindBfeModule(read, peb, &store) == 0 && store.Complete && store.Store && !store.Service,
              "bfe.policy-store-host-is-an-ordering-hint");
        wide(memory, text, L"ipsecsvc.dll");
        PolicyStoreModules service;
        check(FindBfeModule(read, peb, &service) == 0 && service.Service && !service.Store,
              "bfe.service-host-is-not-module-presence");
    }
}
} // namespace knself
