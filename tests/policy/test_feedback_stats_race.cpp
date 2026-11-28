#ifndef MOTHER_H_TEST_BUILD
#error "MOTHER_H_TEST_BUILD must be defined for this test target"
#endif

#include "mother_H/journal/journal_integrity.hpp"
#include "mother_H/policy/journal_feedback_engine.hpp"
#include "mother_H/resource/resource_guard.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

using mother_h::policy::OpPerformanceProfile;
using StatsMap =
    std::unordered_map<std::string, OpPerformanceProfile>;

constexpr int kPass = 0;
constexpr int kFail = 1;
constexpr int kInvalid = 2;

constexpr std::uint64_t kRecordCount = 500;
constexpr std::size_t kReaderCount = 4;
constexpr std::size_t kExpectedProfileCount = 37;

class RaceTestKeyProvider final
    : public mother_h::journal::ISecureKeyProvider {
public:
    mother_h::journal::KeyStatus current_signing_key(
        mother_h::journal::KeyMaterial& out
    ) const noexcept override {
        out = mother_h::journal::KeyMaterial(
            {"stats-race-test", 1},
            std::vector<std::uint8_t>(32, 0x3C)
        );
        return mother_h::journal::KeyStatus::Ok;
    }

    mother_h::journal::KeyStatus verification_key(
        const mother_h::journal::KeyReference& reference,
        mother_h::journal::KeyMaterial& out
    ) const noexcept override {
        if (reference !=
            mother_h::journal::KeyReference{"stats-race-test", 1}) {
            return mother_h::journal::KeyStatus::NotFound;
        }

        out = mother_h::journal::KeyMaterial(
            reference,
            std::vector<std::uint8_t>(32, 0x3C)
        );
        return mother_h::journal::KeyStatus::Ok;
    }

    mother_h::journal::KeyStatus rotate_key(
        const std::string&,
        mother_h::journal::KeyReference&
    ) noexcept override {
        return mother_h::journal::KeyStatus::NotFound;
    }

    mother_h::journal::KeyStatus revoke_key(
        const mother_h::journal::KeyReference&
    ) noexcept override {
        return mother_h::journal::KeyStatus::NotFound;
    }
};

int fail(const char* message) {
    std::cerr << "[FAIL] " << message << '\n';
    return kFail;
}

int invalid(const char* message) {
    std::cerr << "[TEST_INVALID] " << message << '\n';
    return kInvalid;
}

bool valid_profile(const OpPerformanceProfile& profile) {
    if (profile.successes > profile.attempts) {
        return false;
    }

    if (profile.total_steps_used != profile.attempts * 5 ||
        profile.total_time_us != profile.attempts * 10 ||
        profile.successful_steps_used != profile.successes * 5) {
        return false;
    }

    std::uint64_t failed_attempts = 0;

    for (const auto& entry : profile.failure_codes) {
        if (entry.first == 0 || entry.second == 0) {
            return false;
        }
        failed_attempts += entry.second;
    }

    return failed_attempts == profile.attempts - profile.successes;
}

bool valid_snapshot(const StatsMap& stats) {
    for (const auto& entry : stats) {
        if (entry.first.empty() || !valid_profile(entry.second)) {
            return false;
        }
    }
    return true;
}

}  // namespace

int main() {
    RaceTestKeyProvider keys;

    mother_h::resource::ResourceLimits limits;
    limits.max_record_bytes = 1u << 20;
    limits.max_payload_bytes = 1u << 20;
    limits.max_total_input_bytes = 1u << 30;
    limits.max_records = kRecordCount * 4;
    limits.max_profiles = 4096;
    limits.max_failure_codes_per_profile = 4096;
    limits.max_steps = 1u << 30;
    limits.max_elapsed_time_us = 1'000'000'000ull;

    mother_h::resource::ResourceGuard resources(limits);
    mother_h::policy::JournalFeedbackEngine engine(resources);

    std::vector<mother_h::journal::JournalRecord> records;
    records.reserve(kRecordCount);

    auto previous_hash =
        mother_h::journal::JournalIntegrity::genesis_hash();

    for (std::uint64_t lsn = 1; lsn <= kRecordCount; ++lsn) {
        mother_h::journal::JournalRecord record;
        record.lsn = lsn;
        record.timestamp_utc = "2026-11-24T00:00:00.000000000Z";

        const auto op_id =
            static_cast<std::uint32_t>((lsn % 16) + 1);
        const auto target = lsn * 17 + 3;
        const bool succeeded = (lsn % 2 == 0);

        record.payload =
            mother_h::policy::JournalFeedbackEngine::encode_fact_payload(
                {op_id, target, succeeded, 5, 10,
                 succeeded ? 0U : 42U}
            );

        const auto sealed =
            mother_h::journal::JournalIntegrity::seal(
                record, lsn, previous_hash, keys
            );

        if (!sealed) {
            return invalid("Record sealing failed");
        }

        previous_hash = sealed.record_hash;
        records.push_back(std::move(record));
    }

    std::atomic<std::size_t> readers_ready{0};
    std::atomic<bool> writer_started{false};
    std::atomic<bool> writer_done{false};
    std::atomic<bool> invariant_failed{false};
    std::atomic<bool> reader_exception{false};
    std::atomic<std::uint64_t> reads_during_write{0};

    std::vector<std::thread> readers;
    readers.reserve(kReaderCount);

    for (std::size_t reader_index = 0;
         reader_index < kReaderCount;
         ++reader_index) {
        readers.emplace_back([&] {
            try {
                // Take an initial snapshot before the writer starts.
                const auto initial = engine.stats();
                if (!valid_snapshot(initial)) {
                    invariant_failed.store(true,
                                           std::memory_order_relaxed);
                }

                readers_ready.fetch_add(1, std::memory_order_release);

                while (!writer_started.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }

                while (!writer_done.load(std::memory_order_acquire)) {
                    const auto snapshot = engine.stats();

                    reads_during_write.fetch_add(
                        1, std::memory_order_relaxed
                    );

                    if (!valid_snapshot(snapshot)) {
                        invariant_failed.store(
                            true, std::memory_order_relaxed
                        );
                    }

                    std::this_thread::yield();
                }
            } catch (...) {
                reader_exception.store(true,
                                       std::memory_order_relaxed);
                readers_ready.fetch_add(1, std::memory_order_release);
            }
        });
    }

    // Do not start writing until every reader has completed its setup.
    while (readers_ready.load(std::memory_order_acquire) <
           kReaderCount) {
        std::this_thread::yield();
    }

    if (reader_exception.load(std::memory_order_relaxed)) {
        writer_done.store(true, std::memory_order_release);
        for (auto& reader : readers) {
            reader.join();
        }
        return fail("Reader threw an exception during setup");
    }

    bool ingest_ok = true;
    writer_started.store(true, std::memory_order_release);

    for (std::uint64_t index = 0; index < kRecordCount; ++index) {
        const auto result = engine.ingest_record(records[index], keys);

        if (result.status !=
            mother_h::policy::FeedbackStatus::Ingested) {
            ingest_ok = false;
            break;
        }

        if ((index % 4) == 0) {
            std::this_thread::yield();
        }
    }

    writer_done.store(true, std::memory_order_release);

    for (auto& reader : readers) {
        reader.join();
    }

    if (!ingest_ok) {
        return invalid("ingest_record did not ingest every record");
    }

    if (reader_exception.load(std::memory_order_relaxed)) {
        return fail("Reader threw an exception");
    }

    if (reads_during_write.load(std::memory_order_relaxed) == 0) {
        return fail("No stats snapshot was read during the writer phase");
    }

    if (invariant_failed.load(std::memory_order_relaxed)) {
        return fail("A concurrent stats snapshot was inconsistent");
    }

    const auto final_stats = engine.stats();

    if (!valid_snapshot(final_stats)) {
        return fail("Final stats snapshot is inconsistent");
    }

    if (final_stats.size() != kExpectedProfileCount) {
        return fail("Unexpected final profile count");
    }

    std::uint64_t total_attempts = 0;
    std::uint64_t total_successes = 0;
    std::uint64_t total_steps = 0;
    std::uint64_t total_time = 0;
    std::uint64_t total_successful_steps = 0;
    std::uint64_t total_failures = 0;

    for (const auto& entry : final_stats) {
        const auto& profile = entry.second;

        total_attempts += profile.attempts;
        total_successes += profile.successes;
        total_steps += profile.total_steps_used;
        total_time += profile.total_time_us;
        total_successful_steps += profile.successful_steps_used;

        for (const auto& failure : profile.failure_codes) {
            if (failure.first != 42) {
                return fail("Unexpected failure code in final stats");
            }
            total_failures += failure.second;
        }
    }

    if (total_attempts != 500 ||
        total_successes != 250 ||
        total_failures != 250 ||
        total_steps != 2500 ||
        total_time != 5000 ||
        total_successful_steps != 1250) {
        return fail("Final aggregate counters do not match expected values");
    }

    std::cout
        << "[PASS] profiles=" << final_stats.size()
        << " attempts=" << total_attempts
        << " successes=" << total_successes
        << " failures=" << total_failures
        << " concurrent_reads="
        << reads_during_write.load(std::memory_order_relaxed)
        << '\n';

    return kPass;
}
