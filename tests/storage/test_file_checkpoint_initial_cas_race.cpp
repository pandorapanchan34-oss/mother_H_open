#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <stdexcept>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "mother_H/journal/journal_integrity.hpp"
#include "mother_H/storage/file_journal_checkpoint_store.hpp"

#define MH_CHECK(condition)                                                \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__           \
                      << ": " #condition " failed\n";                       \
            std::abort();                                                   \
        }                                                                   \
    } while (false)
namespace {
#ifdef _WIN32
std::wstring get_module_path_w() {
    std::vector<wchar_t> buffer(512);

    for (;;) {
        const DWORD length = ::GetModuleFileNameW(
            nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));

        if (length == 0) {
            throw std::runtime_error("GetModuleFileNameW failed");
        }

        if (length < buffer.size()) {
            return std::wstring(buffer.data(), length);
        }

        if (buffer.size() >= 32768) {
            throw std::runtime_error("Executable path exceeds Windows limit");
        }

        buffer.resize(buffer.size() * 2);
    }
}

std::wstring quote_windows_arg(const std::wstring& arg) {
    std::wstring result = L"\"";
    std::size_t backslashes = 0;

    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
            continue;
        }

        if (ch == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(L'"');
            backslashes = 0;
            continue;
        }

        result.append(backslashes, L'\\');
        backslashes = 0;
        result.push_back(ch);
    }

    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}
#endif


using mother_H::storage::FileJournalCheckpointStore;
using mother_h::journal::CheckpointStatus;
using mother_h::journal::JournalCheckpoint;
using mother_h::journal::JournalHash;
using mother_h::journal::JournalIntegrity;

JournalCheckpoint make_initial_expected() noexcept {
    JournalCheckpoint cp{};
    cp.lsn = 0;
    cp.revision = 0;
    cp.record_hash = JournalIntegrity::genesis_hash();
    return cp;
}

JournalCheckpoint make_worker_candidate(int worker_index) noexcept {
    JournalCheckpoint cp{};
    cp.lsn = 1;
    cp.revision = 1;
    for (std::size_t i = 0; i < cp.record_hash.size(); ++i) {
        cp.record_hash[i] = static_cast<std::uint8_t>((worker_index * 37 + static_cast<int>(i) * 13 + 7) & 0xFF);
    }
    return cp;
}

std::size_t count_temp_files(const std::filesystem::path& dir) {
    std::size_t count = 0;
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) {
        return 0;
    }
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        const std::string name = entry.path().filename().string();
        if (name.find(".tmp.") != std::string::npos) {
            ++count;
        }
    }
    return count;
}

struct ScopedTempDir {
    std::filesystem::path path;
    explicit ScopedTempDir(const std::string& tag) {
        const auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
        path = std::filesystem::temp_directory_path() / ("mother_h_init_cas_" + tag + "_" + std::to_string(now));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
        MH_CHECK(!ec && std::filesystem::exists(path));
    }
    ~ScopedTempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

// Worker entry point:
//   --worker <checkpoint_path> <worker_index> <ready_path> <go_flag_path> <result_out_path>
int run_worker(const std::filesystem::path& cp_path, int worker_index,
               const std::filesystem::path& ready_path,
               const std::filesystem::path& go_flag,
               const std::filesystem::path& result_path) {
    // Publish readiness before waiting for the parent's release signal.
    {
        std::ofstream ready_ofs(ready_path, std::ios::binary | std::ios::trunc);
        if (!ready_ofs.is_open()) {
            return 5;
        }
        ready_ofs << "READY\n";
        ready_ofs.flush();
        if (!ready_ofs.good()) {
            return 5;
        }
    }

    // Wait until parent creates go_flag (bounded spin/sleep up to 15 seconds).
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (true) {
        std::error_code ec;
        const bool released = std::filesystem::exists(go_flag, ec);
        if (ec) {
            return 6;
        }
        if (released) {
            break;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            std::ofstream ofs(result_path, std::ios::binary | std::ios::trunc);
            if (ofs.is_open()) {
                ofs << "TIMEOUT\n";
            }
            return 2;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    FileJournalCheckpointStore store(cp_path);
    const JournalCheckpoint expected = make_initial_expected();
    const JournalCheckpoint candidate = make_worker_candidate(worker_index);
    const CheckpointStatus st = store.compare_and_advance(expected, candidate);

    std::ofstream ofs(result_path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        return 3;
    }
    switch (st) {
        case CheckpointStatus::Ok:
            ofs << "OK\n";
            return 0;
        case CheckpointStatus::Conflict:
            ofs << "CONFLICT\n";
            return 0;
        case CheckpointStatus::NotFound:
            ofs << "NOT_FOUND\n";
            return 1;
        case CheckpointStatus::BackendUnavailable:
            ofs << "BACKEND_UNAVAILABLE\n";
            return 1;
    }
    return 4;
}

struct ChildHandle {
    int worker_index = -1;
    std::filesystem::path result_path;
#ifdef _WIN32
    PROCESS_INFORMATION pi{};
#else
    pid_t pid = -1;
#endif
};

void run_multi_process_initial_cas_race(int num_workers, const std::string& case_tag) {
    ScopedTempDir dir(case_tag);
    const std::filesystem::path cp_path = dir.path / "checkpoint.bin";
    const std::filesystem::path go_flag = dir.path / "go.flag";

    std::vector<ChildHandle> children;
    children.reserve(static_cast<std::size_t>(num_workers));

    // Best-effort cleanup for every child that has been launched.
    // A child is marked as reaped only after termination is confirmed.
    auto terminate_and_reap_all = [&]() -> bool {
        bool cleanup_ok = true;

        for (auto& child : children) {
#ifdef _WIN32
            if (child.pi.hProcess != nullptr) {
                DWORD wait_state =
                    ::WaitForSingleObject(child.pi.hProcess, 0);

                if (wait_state == WAIT_FAILED) {
                    cleanup_ok = false;
                    continue;
                }

                if (wait_state == WAIT_TIMEOUT) {
                    // Termination may race with natural process exit.
                    // Confirm the final state with a bounded wait.
                    (void)::TerminateProcess(child.pi.hProcess, 99);

                    wait_state =
                        ::WaitForSingleObject(child.pi.hProcess, 5000);
                }

                if (wait_state != WAIT_OBJECT_0) {
                    cleanup_ok = false;
                    continue;
                }

                if (child.pi.hThread != nullptr) {
                    if (::CloseHandle(child.pi.hThread)) {
                        child.pi.hThread = nullptr;
                    } else {
                        cleanup_ok = false;
                    }
                }

                if (::CloseHandle(child.pi.hProcess)) {
                    child.pi.hProcess = nullptr;
                } else {
                    cleanup_ok = false;
                }
            } else if (child.pi.hThread != nullptr) {
                if (::CloseHandle(child.pi.hThread)) {
                    child.pi.hThread = nullptr;
                } else {
                    cleanup_ok = false;
                }
            }
#else
            const pid_t target_pid = child.pid;

            if (target_pid > 0) {
                // ESRCH can mean the child exited just before kill().
                // waitpid() below is still required to confirm reaping.
                (void)::kill(target_pid, SIGKILL);

                const auto deadline =
                    std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(5000);

                bool reaped = false;

                while (std::chrono::steady_clock::now() < deadline) {
                    int status = 0;
                    const pid_t wait_result =
                        ::waitpid(target_pid, &status, WNOHANG);

                    if (wait_result == target_pid) {
                        child.pid = -1;
                        reaped = true;
                        break;
                    }

                    if (wait_result == 0) {
                        std::this_thread::sleep_for(
                            std::chrono::milliseconds(10));
                        continue;
                    }

                    if (wait_result < 0 && errno == EINTR) {
                        continue;
                    }

                    // Includes ECHILD and other waitpid failures.
                    cleanup_ok = false;
                    break;
                }

                if (!reaped) {
                    cleanup_ok = false;
                }
            }
#endif
        }

        return cleanup_ok;
    };

    auto fail = [&](const std::string& message) {
        std::cerr << "[FAIL] " << message << "\n";

        if (!terminate_and_reap_all()) {
            std::cerr
                << "[FAIL] One or more child processes could not be "
                   "confirmed terminated/reaped.\n";
        }

        std::abort();
    };
    for (int i = 0; i < num_workers; ++i) {
        ChildHandle child{};
        child.worker_index = i;

        const std::filesystem::path ready_path =
            dir.path / ("worker_" + std::to_string(i) + ".ready");
        child.result_path =
            dir.path / ("worker_" + std::to_string(i) + ".res");

#ifdef _WIN32
        const std::wstring executable = get_module_path_w();

        std::wstring cmd =
            quote_windows_arg(executable) + L" --worker " +
            quote_windows_arg(cp_path.wstring()) + L" " +
            std::to_wstring(i) + L" " +
            quote_windows_arg(ready_path.wstring()) + L" " +
            quote_windows_arg(go_flag.wstring()) + L" " +
            quote_windows_arg(child.result_path.wstring());

        std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
        cmd_buf.push_back(L'\0');

        STARTUPINFOW si{};
        si.cb = sizeof(si);

        const BOOL created = ::CreateProcessW(
            executable.c_str(),
            cmd_buf.data(),
            nullptr,
            nullptr,
            FALSE,
            0,
            nullptr,
            nullptr,
            &si,
            &child.pi);

        if (created == 0) {
            const DWORD error = ::GetLastError();
            fail("CreateProcessW failed in " + case_tag +
                 " (worker " + std::to_string(i) +
                 ", error " + std::to_string(error) + ")");
        }
#else
        const pid_t pid = ::fork();

        if (pid < 0) {
            const int error = errno;
            fail("fork failed in " + case_tag +
                 " (worker " + std::to_string(i) +
                 ", errno " + std::to_string(error) + ")");
        }

        if (pid == 0) {
            const int rc =
                run_worker(cp_path, i, ready_path, go_flag, child.result_path);
            std::_Exit(rc);
        }

        child.pid = pid;
#endif
        children.push_back(child);
    }

    // Wait until every worker has explicitly reported readiness.
    const auto ready_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(15);

    for (const auto& child : children) {
        const std::filesystem::path ready_path =
            dir.path / ("worker_" +
                        std::to_string(child.worker_index) + ".ready");

        while (true) {
            std::error_code ec;
            const bool ready = std::filesystem::exists(ready_path, ec);

            if (ec) {
                fail("Ready-file check failed in " + case_tag +
                     ": " + ec.message());
            }

            if (ready) {
                std::ifstream ready_ifs(ready_path, std::ios::binary);
                if (!ready_ifs.is_open()) {
                    fail("Cannot open ready file in " + case_tag +
                         " (worker " +
                         std::to_string(child.worker_index) + ")");
                }

                std::string ready_token;
                ready_ifs >> ready_token;
                if (ready_token != "READY") {
                    fail("Invalid ready token in " + case_tag +
                         " (worker " +
                         std::to_string(child.worker_index) +
                         "): " + ready_token);
                }
                break;
            }

            if (std::chrono::steady_clock::now() >= ready_deadline) {
                fail("Worker readiness timed out in " + case_tag +
                     " (worker " +
                     std::to_string(child.worker_index) + ")");
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    // All workers are now blocked at the release barrier.
    {
        std::ofstream go_ofs(go_flag, std::ios::binary | std::ios::trunc);
        if (!go_ofs.is_open()) {
            fail("Cannot create go flag in " + case_tag);
        }

        go_ofs << "GO\n";
        go_ofs.flush();

        if (!go_ofs.good()) {
            fail("Cannot write go flag in " + case_tag);
        }
    }

    int ok_count = 0;
    int conflict_count = 0;
    int winner_index = -1;

    for (auto& child : children) {
#ifdef _WIN32
        const DWORD wait_rc =
            ::WaitForSingleObject(child.pi.hProcess, 15000);

        if (wait_rc != WAIT_OBJECT_0) {
            fail("Child wait failed or timed out in " + case_tag +
                 " (worker " + std::to_string(child.worker_index) +
                 ", wait result " + std::to_string(wait_rc) + ")");
        }

        DWORD exit_code = 99;
        if (::GetExitCodeProcess(child.pi.hProcess, &exit_code) == 0) {
            const DWORD error = ::GetLastError();
            fail("GetExitCodeProcess failed in " + case_tag +
                 " (error " + std::to_string(error) + ")");
        }

        if (child.pi.hThread != nullptr) {
            (void)::CloseHandle(child.pi.hThread);
            child.pi.hThread = nullptr;
        }
        (void)::CloseHandle(child.pi.hProcess);
        child.pi.hProcess = nullptr;

        if (exit_code != 0) {
            fail("Child exited with nonzero status in " + case_tag +
                 " (worker " + std::to_string(child.worker_index) +
                 ", exit code " + std::to_string(exit_code) + ")");
        }
#else
        const auto wait_deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(15);

        int status = 0;
        while (true) {
            const pid_t wait_result =
                ::waitpid(child.pid, &status, WNOHANG);

            if (wait_result == child.pid) {
                child.pid = -1;
                break;
            }

            if (wait_result < 0) {
                if (errno == EINTR) {
                    continue;
                }

                const int error = errno;
                fail("waitpid failed in " + case_tag +
                     " (worker " +
                     std::to_string(child.worker_index) +
                     ", errno " + std::to_string(error) + ")");
            }

            if (std::chrono::steady_clock::now() >= wait_deadline) {
                fail("Child timed out in " + case_tag +
                     " (worker " +
                     std::to_string(child.worker_index) + ")");
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }

        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fail("Child exited abnormally in " + case_tag +
                 " (worker " +
                 std::to_string(child.worker_index) + ")");
        }
#endif

        std::ifstream result_ifs(child.result_path, std::ios::binary);
        if (!result_ifs.is_open()) {
            fail("Cannot open worker result file in " + case_tag +
                 " (worker " +
                 std::to_string(child.worker_index) + ")");
        }

        std::string token;
        result_ifs >> token;

        if (token == "OK") {
            ++ok_count;
            winner_index = child.worker_index;
        } else if (token == "CONFLICT") {
            ++conflict_count;
        } else {
            fail("Unexpected worker result token in " + case_tag +
                 " (worker " +
                 std::to_string(child.worker_index) +
                 "): " + token);
        }
    }

    MH_CHECK(ok_count == 1);
    MH_CHECK(conflict_count == (num_workers - 1));
    MH_CHECK(winner_index >= 0);

    // Verify persisted checkpoint matches winner exactly and zero temp files remain.
    FileJournalCheckpointStore verify_store(cp_path);
    JournalCheckpoint loaded{};
    MH_CHECK(verify_store.load(loaded) == CheckpointStatus::Ok);

    const JournalCheckpoint expected_winner =
        make_worker_candidate(winner_index);

    MH_CHECK(loaded.lsn == expected_winner.lsn);
    MH_CHECK(loaded.revision == expected_winner.revision);
    MH_CHECK(JournalIntegrity::hash_equal(
        loaded.record_hash, expected_winner.record_hash));
    MH_CHECK(count_temp_files(dir.path) == 0);
}
void test_invalid_initial_expectations_rejected() {
    ScopedTempDir dir("init_cas_03");
    const std::filesystem::path cp_path = dir.path / "checkpoint.bin";
    FileJournalCheckpointStore store(cp_path);

    const JournalCheckpoint valid_next = make_worker_candidate(1);

    // (a) expected.lsn != 0
    JournalCheckpoint bad_lsn = make_initial_expected();
    bad_lsn.lsn = 1;
    MH_CHECK(store.compare_and_advance(bad_lsn, valid_next) == CheckpointStatus::Conflict);

    // (b) expected.revision != 0
    JournalCheckpoint bad_rev = make_initial_expected();
    bad_rev.revision = 1;
    MH_CHECK(store.compare_and_advance(bad_rev, valid_next) == CheckpointStatus::Conflict);

    // (c) expected.record_hash != genesis_hash
    JournalCheckpoint bad_hash = make_initial_expected();
    bad_hash.record_hash[0] ^= 0x01;
    MH_CHECK(store.compare_and_advance(bad_hash, valid_next) == CheckpointStatus::Conflict);

    // (d) next.revision == 0
    JournalCheckpoint bad_next = valid_next;
    bad_next.revision = 0;
    MH_CHECK(store.compare_and_advance(make_initial_expected(), bad_next) == CheckpointStatus::Conflict);

    // (e) next.lsn == 0
    JournalCheckpoint bad_next_lsn = valid_next;
    bad_next_lsn.lsn = 0;
    MH_CHECK(store.compare_and_advance(make_initial_expected(), bad_next_lsn) == CheckpointStatus::Conflict);

    JournalCheckpoint out{};
    MH_CHECK(store.load(out) == CheckpointStatus::NotFound);
    MH_CHECK(count_temp_files(dir.path) == 0);
}

void test_deterministic_fault_injection_and_cleanup() {
    ScopedTempDir dir("init_cas_04");
    const std::filesystem::path cp_path = dir.path / "checkpoint.bin";
    FileJournalCheckpointStore store(cp_path);

    const JournalCheckpoint init_exp = make_initial_expected();
    const JournalCheckpoint cand_a = make_worker_candidate(1);
    const JournalCheckpoint cand_b = make_worker_candidate(2);

    // (c0) Simulated temp creation failure -> BackendUnavailable, no destination, no temp files
    FileJournalCheckpointStore::thread_fault_hooks().fail_temp_create = true;
    MH_CHECK(store.compare_and_advance(init_exp, cand_a) == CheckpointStatus::BackendUnavailable);
    FileJournalCheckpointStore::thread_fault_hooks().fail_temp_create = false;

    JournalCheckpoint absent_after_temp_failure{};
    MH_CHECK(store.load(absent_after_temp_failure) == CheckpointStatus::NotFound);
    MH_CHECK(count_temp_files(dir.path) == 0);

    // (c1) Simulated file sync failure -> BackendUnavailable and 0 temp files left
    FileJournalCheckpointStore::thread_fault_hooks().fail_file_sync = true;
    MH_CHECK(store.compare_and_advance(init_exp, cand_a) == CheckpointStatus::BackendUnavailable);
    FileJournalCheckpointStore::thread_fault_hooks().fail_file_sync = false;
    MH_CHECK(count_temp_files(dir.path) == 0);

    // (c2) Simulated publish failure -> BackendUnavailable and 0 temp files left
    FileJournalCheckpointStore::thread_fault_hooks().fail_publish = true;
    MH_CHECK(store.compare_and_advance(init_exp, cand_a) == CheckpointStatus::BackendUnavailable);
    FileJournalCheckpointStore::thread_fault_hooks().fail_publish = false;
    MH_CHECK(count_temp_files(dir.path) == 0);

    // (d) Simulated parent directory sync failure after publish:
    //     publish succeeded on filesystem, so BackendUnavailable is returned,
    //     AND subsequent initial-create attempt sees the published file and returns Conflict.
    FileJournalCheckpointStore::thread_fault_hooks().fail_dir_sync = true;
    MH_CHECK(store.compare_and_advance(init_exp, cand_a) == CheckpointStatus::BackendUnavailable);
    FileJournalCheckpointStore::thread_fault_hooks().fail_dir_sync = false;
    MH_CHECK(count_temp_files(dir.path) == 0);

    // Destination is already present -> second initial-create attempt must fail with Conflict
    MH_CHECK(store.compare_and_advance(init_exp, cand_b) == CheckpointStatus::Conflict);
    MH_CHECK(count_temp_files(dir.path) == 0);

    // Verify stored checkpoint still holds cand_a
    JournalCheckpoint loaded{};
    MH_CHECK(store.load(loaded) == CheckpointStatus::Ok);
    MH_CHECK(JournalIntegrity::hash_equal(loaded.record_hash, cand_a.record_hash));
}

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
    if (argc == 7 && std::wcscmp(argv[1], L"--worker") == 0) {
        const int worker_index =
            static_cast<int>(std::wcstol(argv[3], nullptr, 10));

        return run_worker(
            std::filesystem::path(argv[2]),
            worker_index,
            std::filesystem::path(argv[4]),
            std::filesystem::path(argv[5]),
            std::filesystem::path(argv[6]));
    }

    run_multi_process_initial_cas_race(2, "init_cas_01_2procs");
    std::cout << "[PASS] INIT-CAS-01: 2-process simultaneous initial create exclusive CAS\n";

    run_multi_process_initial_cas_race(8, "init_cas_02_8procs");
    std::cout << "[PASS] INIT-CAS-02: 8-process simultaneous initial create stress\n";

    test_invalid_initial_expectations_rejected();
    std::cout << "[PASS] INIT-CAS-03: Invalid initial expectations rejected fail-closed\n";

    test_deterministic_fault_injection_and_cleanup();
    std::cout << "[PASS] INIT-CAS-04: Deterministic fault injection & temp file cleanup\n";

    std::cout << "file_checkpoint_initial_cas_race: ALL PASSED.\n";
    return 0;
}
#else
int main(int argc, char** argv) {
    if (argc == 7 && std::strcmp(argv[1], "--worker") == 0) {
        return run_worker(argv[2], std::atoi(argv[3]), argv[4], argv[5], argv[6]);
    }

    run_multi_process_initial_cas_race(2, "init_cas_01_2procs");
    std::cout << "[PASS] INIT-CAS-01: 2-process simultaneous initial create exclusive CAS\n";

    run_multi_process_initial_cas_race(8, "init_cas_02_8procs");
    std::cout << "[PASS] INIT-CAS-02: 8-process simultaneous initial create stress\n";

    test_invalid_initial_expectations_rejected();
    std::cout << "[PASS] INIT-CAS-03: Invalid initial expectations rejected fail-closed\n";

    test_deterministic_fault_injection_and_cleanup();
    std::cout << "[PASS] INIT-CAS-04: Deterministic fault injection & temp file cleanup\n";

    std::cout << "file_checkpoint_initial_cas_race: ALL PASSED.\n";
    return 0;
}
#endif
