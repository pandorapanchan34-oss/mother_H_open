#ifndef MOTHER_H_STORAGE_FILE_JOURNAL_CHECKPOINT_STORE_HPP
#define MOTHER_H_STORAGE_FILE_JOURNAL_CHECKPOINT_STORE_HPP

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <thread>
#include <utility>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "mother_H/journal/journal_integrity.hpp"

namespace mother_H::storage {

class FileJournalCheckpointStore : public mother_h::journal::IJournalCheckpointStore {
public:
#ifdef MOTHER_H_TEST_BUILD
    struct TestFaultHooks {
        bool fail_temp_create = false;
        bool fail_file_sync   = false;
        bool fail_publish     = false;
        bool fail_dir_sync    = false;
        std::function<void()> before_initial_publish{};
    };

    static TestFaultHooks& thread_fault_hooks() noexcept {
        thread_local TestFaultHooks hooks{};
        return hooks;
    }
#endif

    explicit FileJournalCheckpointStore(std::filesystem::path file_path)
        : file_path_(std::move(file_path)) {}
    ~FileJournalCheckpointStore() override = default;

    mother_h::journal::CheckpointStatus load(mother_h::journal::JournalCheckpoint& out) const noexcept override {
        std::error_code ec;
        const bool exists = std::filesystem::exists(file_path_, ec);
        if (ec) {
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
        if (!exists) {
            return mother_h::journal::CheckpointStatus::NotFound;
        }
        std::ifstream ifs(file_path_, std::ios::binary | std::ios::ate);
        if (!ifs.is_open()) {
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
        const auto file_size = ifs.tellg();
        if (file_size == std::streampos(-1) ||
            file_size != static_cast<std::streampos>(sizeof(mother_h::journal::JournalCheckpoint))) {
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
        ifs.seekg(0, std::ios::beg);
        if (!ifs.good()) {
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
        mother_h::journal::JournalCheckpoint candidate{};
        ifs.read(
            reinterpret_cast<char*>(&candidate),
            static_cast<std::streamsize>(sizeof(candidate))
        );
        if (ifs.gcount() != static_cast<std::streamsize>(sizeof(candidate)) || !ifs.good()) {
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
        out = candidate;
        return mother_h::journal::CheckpointStatus::Ok;
    }

    // Contract:
    // - Initial create (load() == NotFound): uses create-exclusive atomic placement
    //   (MoveFileExW without MOVEFILE_REPLACE_EXISTING on Windows; link() + unlink() +
    //   parent dir fsync() on POSIX). Concurrent initial creation allows at most one
    //   winner (Ok) and returns Conflict to losing callers.
    // - Partial failure note (POSIX): if link(tmp, dst) succeeds but subsequent unlink(tmp)
    //   or parent dir fsync() fails, dst is already published on the filesystem even though
    //   BackendUnavailable is returned; callers must re-read via load() rather than assuming
    //   NotFound.
    mother_h::journal::CheckpointStatus compare_and_advance(
        const mother_h::journal::JournalCheckpoint& expected,
        const mother_h::journal::JournalCheckpoint& next) noexcept override {
        mother_h::journal::JournalCheckpoint current{};
        const auto load_status = load(current);

        if (load_status == mother_h::journal::CheckpointStatus::BackendUnavailable) {
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }

        const bool is_initial_create = (load_status == mother_h::journal::CheckpointStatus::NotFound);
        if (is_initial_create) {
            if (expected.lsn != 0 || expected.revision != 0 ||
                !mother_h::journal::JournalIntegrity::hash_equal(
                    expected.record_hash, mother_h::journal::JournalIntegrity::genesis_hash())) {
                return mother_h::journal::CheckpointStatus::Conflict;
            }
            if (next.revision == 0 || next.lsn == 0) {
                return mother_h::journal::CheckpointStatus::Conflict;
            }
        } else if (load_status == mother_h::journal::CheckpointStatus::Ok) {
            if (current.lsn != expected.lsn ||
                current.revision != expected.revision ||
                !mother_h::journal::JournalIntegrity::hash_equal(
                    current.record_hash, expected.record_hash)) {
                return mother_h::journal::CheckpointStatus::Conflict;
            }

            if (next.lsn < current.lsn || next.revision <= current.revision ||
                (next.lsn == current.lsn &&
                 !mother_h::journal::JournalIntegrity::hash_equal(
                     next.record_hash, current.record_hash))) {
                return mother_h::journal::CheckpointStatus::Conflict;
            }
        } else {
            return mother_h::journal::CheckpointStatus::Conflict;
        }

        std::filesystem::path tmp_path;
        if (!write_and_sync_temp(next, tmp_path)) {
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }

#ifdef MOTHER_H_TEST_BUILD
        if (is_initial_create && thread_fault_hooks().before_initial_publish) {
            try {
                thread_fault_hooks().before_initial_publish();
            } catch (...) {
                remove_quietly(tmp_path);
                return mother_h::journal::CheckpointStatus::BackendUnavailable;
            }
        }
#endif

        if (is_initial_create) {
            return publish_initial_exclusive(tmp_path, file_path_);
        }
        return publish_replace_existing(tmp_path, file_path_);
    }

    mother_h::journal::CheckpointIsolation verify_independence(
        const mother_h::journal::JournalStorageIdentity& journal_storage) const noexcept override {
        (void)journal_storage;
        return mother_h::journal::CheckpointIsolation::Unverified;
    }

private:
    static constexpr std::size_t kMaxTempCreateAttempts = 64;

    static std::uint64_t current_pid() noexcept {
#ifdef _WIN32
        return static_cast<std::uint64_t>(::GetCurrentProcessId());
#else
        return static_cast<std::uint64_t>(::getpid());
#endif
    }

    static std::uint64_t current_tid_hash() noexcept {
        return static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
    }

    static void remove_quietly(const std::filesystem::path& target) noexcept {
        std::error_code ec;
        std::filesystem::remove(target, ec);
    }

    std::filesystem::path make_candidate_temp_path() const {
        const auto pid = current_pid();
        const auto tid = current_tid_hash();
        const auto seq = temp_counter_.fetch_add(1, std::memory_order_relaxed);
        std::filesystem::path candidate = file_path_;
        candidate += ".tmp." + std::to_string(pid) + "." + std::to_string(tid) + "." + std::to_string(seq);
        return candidate;
    }

    bool write_and_sync_temp(
        const mother_h::journal::JournalCheckpoint& data,
        std::filesystem::path& out_tmp_path
    ) const noexcept {
#ifdef MOTHER_H_TEST_BUILD
        if (thread_fault_hooks().fail_temp_create) {
            return false;
        }
#endif
        try {
            const auto* bytes = reinterpret_cast<const char*>(&data);
            const std::size_t total_size = sizeof(data);

#ifdef _WIN32
            HANDLE hFile = INVALID_HANDLE_VALUE;
            std::filesystem::path candidate;
            for (std::size_t attempt = 0; attempt < kMaxTempCreateAttempts; ++attempt) {
                candidate = make_candidate_temp_path();
                hFile = ::CreateFileW(
                    candidate.c_str(),
                    GENERIC_WRITE,
                    0,
                    nullptr,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_TEMPORARY,
                    nullptr
                );
                if (hFile != INVALID_HANDLE_VALUE) {
                    break;
                }
                const DWORD err = ::GetLastError();
                if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
                    return false;
                }
            }
            if (hFile == INVALID_HANDLE_VALUE) {
                return false;
            }

            std::size_t offset = 0;
            while (offset < total_size) {
                const DWORD to_write = static_cast<DWORD>(total_size - offset);
                DWORD written = 0;
                if (::WriteFile(hFile, bytes + offset, to_write, &written, nullptr) == 0 || written == 0) {
                    ::CloseHandle(hFile);
                    remove_quietly(candidate);
                    return false;
                }
                offset += static_cast<std::size_t>(written);
            }

#ifdef MOTHER_H_TEST_BUILD
            if (thread_fault_hooks().fail_file_sync) {
                ::CloseHandle(hFile);
                remove_quietly(candidate);
                return false;
            }
#endif
            if (::FlushFileBuffers(hFile) == 0) {
                ::CloseHandle(hFile);
                remove_quietly(candidate);
                return false;
            }
            if (::CloseHandle(hFile) == 0) {
                remove_quietly(candidate);
                return false;
            }
            out_tmp_path = std::move(candidate);
            return true;
#else
            int fd = -1;
            std::filesystem::path candidate;
            for (std::size_t attempt = 0; attempt < kMaxTempCreateAttempts; ++attempt) {
                candidate = make_candidate_temp_path();
                fd = ::open(candidate.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
                if (fd >= 0) {
                    break;
                }
                if (errno != EEXIST) {
                    return false;
                }
            }
            if (fd < 0) {
                return false;
            }

            std::size_t offset = 0;
            while (offset < total_size) {
                const ssize_t written = ::write(fd, bytes + offset, total_size - offset);
                if (written < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    ::close(fd);
                    remove_quietly(candidate);
                    return false;
                }
                if (written == 0) {
                    ::close(fd);
                    remove_quietly(candidate);
                    return false;
                }
                offset += static_cast<std::size_t>(written);
            }

#ifdef MOTHER_H_TEST_BUILD
            if (thread_fault_hooks().fail_file_sync) {
                ::close(fd);
                remove_quietly(candidate);
                return false;
            }
#endif
            if (::fsync(fd) != 0) {
                ::close(fd);
                remove_quietly(candidate);
                return false;
            }
            if (::close(fd) != 0) {
                remove_quietly(candidate);
                return false;
            }
            out_tmp_path = std::move(candidate);
            return true;
#endif
        } catch (...) {
            return false;
        }
    }

#ifndef _WIN32
    static bool sync_parent_directory(const std::filesystem::path& destination) noexcept {
#ifdef MOTHER_H_TEST_BUILD
        if (thread_fault_hooks().fail_dir_sync) {
            return false;
        }
#endif
        std::filesystem::path parent = destination.parent_path();
        if (parent.empty()) {
            parent = ".";
        }
        const int dir_fd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY);
        if (dir_fd < 0) {
            return false;
        }
        const int rc = ::fsync(dir_fd);
        const int close_rc = ::close(dir_fd);
        return (rc == 0) && (close_rc == 0);
    }
#endif

    static mother_h::journal::CheckpointStatus publish_initial_exclusive(
        const std::filesystem::path& source,
        const std::filesystem::path& destination
    ) noexcept {
#ifdef MOTHER_H_TEST_BUILD
        if (thread_fault_hooks().fail_publish) {
            remove_quietly(source);
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
#endif
#ifdef _WIN32
        // Create-exclusive move: omit MOVEFILE_REPLACE_EXISTING so an existing destination fails atomically.
        if (::MoveFileExW(source.c_str(), destination.c_str(), MOVEFILE_WRITE_THROUGH) != 0) {
#ifdef MOTHER_H_TEST_BUILD
            if (thread_fault_hooks().fail_dir_sync) {
                return mother_h::journal::CheckpointStatus::BackendUnavailable;
            }
#endif
            return mother_h::journal::CheckpointStatus::Ok;
        }
        const DWORD err = ::GetLastError();
        remove_quietly(source);
        if (err == ERROR_ALREADY_EXISTS) {
            return mother_h::journal::CheckpointStatus::Conflict;
        }
        if (err == ERROR_ACCESS_DENIED) {
            const DWORD attrs = ::GetFileAttributesW(destination.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES) {
                return mother_h::journal::CheckpointStatus::Conflict;
            }
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
        return mother_h::journal::CheckpointStatus::BackendUnavailable;
#else
        // Phase 1: hard-link creates destination exclusively (fails with EEXIST if already present).
        if (::link(source.c_str(), destination.c_str()) != 0) {
            const int saved_errno = errno;
            remove_quietly(source);
            if (saved_errno == EEXIST) {
                return mother_h::journal::CheckpointStatus::Conflict;
            }
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }

        // Phase 2: link() succeeded -> destination is now published on filesystem.
        if (::unlink(source.c_str()) != 0) {
            // Destination is already published; report BackendUnavailable so caller re-checks load().
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }

        // Phase 3: persist parent directory entry.
        if (!sync_parent_directory(destination)) {
            // Destination is already published, but durability guarantee is incomplete.
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
        return mother_h::journal::CheckpointStatus::Ok;
#endif
    }

    static mother_h::journal::CheckpointStatus publish_replace_existing(
        const std::filesystem::path& source,
        const std::filesystem::path& destination
    ) noexcept {
#ifdef MOTHER_H_TEST_BUILD
        if (thread_fault_hooks().fail_publish) {
            remove_quietly(source);
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
#endif
#ifdef _WIN32
        if (::MoveFileExW(
                source.c_str(), destination.c_str(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
            ) == 0) {
            remove_quietly(source);
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
#ifdef MOTHER_H_TEST_BUILD
        if (thread_fault_hooks().fail_dir_sync) {
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
#endif
        return mother_h::journal::CheckpointStatus::Ok;
#else
        if (::rename(source.c_str(), destination.c_str()) != 0) {
            remove_quietly(source);
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
        if (!sync_parent_directory(destination)) {
            return mother_h::journal::CheckpointStatus::BackendUnavailable;
        }
        return mother_h::journal::CheckpointStatus::Ok;
#endif
    }

    std::filesystem::path file_path_;
    inline static std::atomic<std::uint64_t> temp_counter_{0};
};

} // namespace mother_H::storage

#endif // MOTHER_H_STORAGE_FILE_JOURNAL_CHECKPOINT_STORE_HPP