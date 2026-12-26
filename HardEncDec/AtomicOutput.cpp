#include "AtomicOutput.h"
#include "CliStyle.h"
#include "EncDecUtils.h"
#include <openssl/rand.h>
#include <iostream>
#include <stdexcept>
#include <system_error>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#endif

namespace fs = std::filesystem;

#ifdef _WIN32
static std::system_error ioError(const char* what) {
    return std::system_error(GetLastError(), std::system_category(), what);
}

// Bind access to the actual process user, even when the default owner is a group.
static HANDLE createPrivateFile(const fs::path& path) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        throw ioError("Cannot open user token");
    }
    alignas(TOKEN_USER) unsigned char storage[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD length;
    if (!GetTokenInformation(token, TokenUser, storage, sizeof(storage), &length)) {
        auto error = ioError("Cannot identify current user");
        CloseHandle(token);
        throw error;
    }
    CloseHandle(token);
    PSID user = reinterpret_cast<TOKEN_USER*>(storage)->User.Sid;
    alignas(ACL) unsigned char buffer[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE];
    auto acl = reinterpret_cast<PACL>(buffer);
    SECURITY_DESCRIPTOR descriptor;
    if (!InitializeAcl(acl, sizeof(buffer), ACL_REVISION) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, user) ||
        !InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        throw ioError("Cannot create private file permissions");
    }
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), &descriptor, FALSE};
    return CreateFileW(path.c_str(), GENERIC_WRITE, 0, &security, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
}

static std::int64_t ticks(FILETIME value) {
    return static_cast<std::int64_t>((uint64_t(value.dwHighDateTime) << 32) | value.dwLowDateTime);
}

std::optional<FileState> inspectFile(const fs::path& path, bool followLinks) {
    HANDLE file = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | (followLinks ? 0 : FILE_FLAG_OPEN_REPARSE_POINT), nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return std::nullopt;
        throw ioError("Cannot inspect file");
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file, &info)) {
        auto error = ioError("Cannot read file information");
        CloseHandle(file);
        throw error;
    }
    CloseHandle(file);
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) {
        throw std::runtime_error("Expected a regular file");
    }
    return FileState{info.dwVolumeSerialNumber,
        (uint64_t(info.nFileIndexHigh) << 32) | info.nFileIndexLow,
        (uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow,
        ticks(info.ftLastWriteTime) / 10000000 - 11644473600LL, ticks(info.ftCreationTime),
        static_cast<long>((ticks(info.ftLastWriteTime) % 10000000) * 100), 0,
        static_cast<unsigned char>((info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 4 : 6)};
}
#else
static std::system_error ioError(const char* what) {
    return std::system_error(errno, std::generic_category(), what);
}

std::optional<FileState> inspectFile(const fs::path& path, bool followLinks) {
    struct stat st{};
    if ((followLinks ? ::stat : ::lstat)(path.c_str(), &st) != 0) {
        if (errno == ENOENT) return std::nullopt;
        throw ioError("Cannot inspect file");
    }
    if (!S_ISREG(st.st_mode)) throw std::runtime_error("Expected a regular file");
    return FileState{st.st_dev, st.st_ino, static_cast<uintmax_t>(st.st_size),
        st.st_mtim.tv_sec, st.st_ctim.tv_sec, st.st_mtim.tv_nsec, st.st_ctim.tv_nsec,
        static_cast<unsigned char>((st.st_mode >> 6) & 6)};
}

bool AtomicOutput::ownsScratch() const noexcept {
    struct stat st{};
    return ::lstat(scratch_.c_str(), &st) == 0 && st.st_dev == device_ && st.st_ino == inode_;
}
#endif

// Check creation rights without touching the directory. The exclusive open
// after derivation still handles changes and filesystem-specific restrictions.
void requireWritableDirectory(const fs::path& directory) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(directory.c_str(), FILE_ADD_FILE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
        CloseHandle(handle);
        return;
    }
#else
    if (::access(directory.c_str(), W_OK | X_OK) == 0) return;
#endif
    auto error = ioError("Cannot write to output directory");
    throw std::runtime_error(utf8(directory) + ": " + error.what());
}

AtomicOutput::AtomicOutput(const fs::path& target, std::optional<FileState> expected)
    : target_(target), expected_(expected) {
    for (int attempt = 0; attempt < 16; ++attempt) {
        unsigned char random[16];
        if (RAND_bytes(random, sizeof(random)) != 1) throw std::runtime_error("Cannot generate scratch name");
        const char* hex = "0123456789abcdef";
        std::string name = ".";
        for (auto byte : random) {
            name += hex[byte >> 4];
            name += hex[byte & 15];
        }
        scratch_ = target.parent_path() / (name + ".hedtmp");
#ifdef _WIN32
        handle_ = createPrivateFile(scratch_);
        if (handle_ != INVALID_HANDLE_VALUE) return;
        if (GetLastError() != ERROR_FILE_EXISTS) throw ioError("Cannot create scratch file");
#else
        fd_ = ::open(scratch_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd_ >= 0) {
            struct stat st{};
            if (::fstat(fd_, &st) != 0) {
                auto error = ioError("Cannot inspect scratch file");
                ::close(fd_);
                ::unlink(scratch_.c_str());
                throw error;
            }
            access_ = static_cast<unsigned char>((st.st_mode >> 6) & 6);
            device_ = st.st_dev;
            inode_ = st.st_ino;
            return;
        }
        if (errno != EEXIST) throw ioError("Cannot create scratch file");
#endif
    }
    throw std::runtime_error("Could not allocate a unique temporary file");
}

AtomicOutput::~AtomicOutput() {
#ifdef _WIN32
    if (handle_) CloseHandle(handle_);
    if (!scratch_.empty()) DeleteFileW(scratch_.c_str());
#else
    if (!scratch_.empty() && ownsScratch()) ::unlink(scratch_.c_str());
    if (fd_ >= 0) ::close(fd_);
#endif
}

void AtomicOutput::write(const void* data, size_t size) {
    auto next = static_cast<const unsigned char*>(data);
    while (size) {
#ifdef _WIN32
        DWORD written;
        if (!WriteFile(handle_, next, static_cast<DWORD>(size), &written, nullptr)) throw ioError("Write failed");
#else
        const auto written = ::write(fd_, next, size);
        if (written < 0 && errno == EINTR) continue;
        if (written < 0) throw ioError("Write failed");
#endif
        if (!written) throw std::runtime_error("Short write");
        next += written;
        size -= written;
    }
}

void AtomicOutput::selectSibling(const fs::path& target, std::optional<FileState> expected) {
    if (target.parent_path() != target_.parent_path() || target == scratch_) {
        throw std::runtime_error("Restored name must stay in the output folder");
    }
    target_ = target;
    expected_ = expected;
}

void AtomicOutput::restoreMetadata(int64_t seconds, uint32_t nanos, unsigned char access) {
    if (nanos >= 1000000000 || (access & ~6)) throw std::runtime_error("Invalid file metadata");
#ifdef _WIN32
    if (seconds < -11644473600LL || seconds > 253402300799LL) {
        throw std::runtime_error("Timestamp outside the supported Windows range");
    }
    uint64_t value = (seconds + 11644473600LL) * 10000000ULL + nanos / 100;
    FILETIME time{static_cast<DWORD>(value), static_cast<DWORD>(value >> 32)};
    if (!SetFileTime(handle_, nullptr, nullptr, &time)) throw ioError("Cannot restore timestamp");
    // Keep the private Windows DACL. POSIX mode flags do not describe an ACL.
#else
    timespec times[2] = {{0, UTIME_OMIT}, {static_cast<time_t>(seconds), static_cast<long>(nanos)}};
    if (times[1].tv_sec != seconds || ::futimens(fd_, times) != 0) throw ioError("Cannot restore timestamp");
    access_ &= access;
#endif
}

void AtomicOutput::commit() {
#ifdef _WIN32
    if (!FlushFileBuffers(handle_)) throw ioError("Flush failed");
    if (!CloseHandle(std::exchange(handle_, nullptr))) throw ioError("Close failed");
#else
    // Never add executable, group or public access, or relax an existing target.
    if (expected_) access_ &= expected_->access;
    if (::fchmod(fd_, access_ << 6) != 0) throw ioError("Cannot set private permissions");
    if (::fsync(fd_) != 0) throw ioError("Flush failed");
    if (!ownsScratch()) throw std::runtime_error("Temporary file changed during operation");
    if (::close(std::exchange(fd_, -1)) != 0) throw ioError("Close failed");
#endif
    checkCancelled();
    if (expected_ && inspectFile(target_) != expected_) {
        throw std::runtime_error("Destination changed after approval. Check the file and try again");
    }
    publish();
#ifndef _WIN32
    if (!(access_ & 4)) {
        std::cerr << style::yellow("Warning: " + utf8(target_)
                  + " was saved without owner read permission. Check the file permissions before use.", true)
                  << '\n';
    }
#endif
}

void AtomicOutput::publish() {
#ifdef _WIN32
    if (!MoveFileExW(scratch_.c_str(), target_.c_str(), expected_ ? MOVEFILE_REPLACE_EXISTING : 0)) {
        throw ioError("Cannot publish output");
    }
#else
    if (expected_) {
        if (::rename(scratch_.c_str(), target_.c_str()) != 0) throw ioError("Cannot replace output");
    } else {
#ifdef __linux__
        if (::renameat2(AT_FDCWD, scratch_.c_str(), AT_FDCWD, target_.c_str(), RENAME_NOREPLACE) == 0) {
            scratch_.clear();
            return;
        }
        if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP) throw ioError("Cannot publish output");
#endif
        // link() creates the new name atomically and fails if it is already taken.
        if (::link(scratch_.c_str(), target_.c_str()) != 0) throw ioError("Cannot publish output");
        if (::unlink(scratch_.c_str()) != 0) return; // destructor retries cleanup
    }
#endif
    scratch_.clear();
}
