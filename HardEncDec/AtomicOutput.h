#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>

struct FileState {
    std::uintmax_t volume, id, size;
    std::int64_t modified, changed;
    long modifiedNanos = 0, changedNanos = 0;
    unsigned char access = 6;
    bool operator==(const FileState&) const = default;
};

std::optional<FileState> inspectFile(const std::filesystem::path& path, bool followLinks = false);

void requireWritableDirectory(const std::filesystem::path& directory);

// Write only to a private, exclusively created sibling. An empty expected state
// means the caller never authorized replacement, even if a file appears later.
class AtomicOutput {
public:
    AtomicOutput(const std::filesystem::path& target, std::optional<FileState> expected);
    ~AtomicOutput();
    AtomicOutput(const AtomicOutput&) = delete;
    AtomicOutput& operator=(const AtomicOutput&) = delete;
    void write(const void* data, size_t size);
    void selectSibling(const std::filesystem::path& target, std::optional<FileState> expected);
    void restoreMetadata(int64_t seconds, uint32_t nanos, unsigned char access);
    void commit();

private:
    void publish();
    std::filesystem::path target_, scratch_;
    std::optional<FileState> expected_;
#ifdef _WIN32
    void* handle_ = nullptr;
#else
    int fd_ = -1;
    unsigned char access_ = 6;
    std::uintmax_t device_ = 0, inode_ = 0;
    bool ownsScratch() const noexcept;
#endif
};
