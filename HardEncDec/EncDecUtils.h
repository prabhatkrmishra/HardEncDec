#pragma once

#ifndef ENCDEC_UTILS_H
#define ENCDEC_UTILS_H

#include "CliStyle.h"
#include <cstdint>
#include <chrono>
#include <iosfwd>
#include <filesystem>
#include <string>

// Encryption constants
constexpr int PBKDF2_ITERATIONS = 100000000; // 100 million iterations
const int AES_KEYLEN = 32;
const int AES_IVLEN = 12;
const int SALT_SIZE = 16;
const int TAG_SIZE = 16;
const size_t BUFFER_SIZE = 512 * 1024; // 512KB
constexpr uint8_t FILE_VERSION = 5;

void generateRandomPassword(std::string& password, size_t length);

std::string utf8(const std::filesystem::path& path);
std::filesystem::path nativePath(const std::string& text);

void saveKey(const std::string& key, const std::filesystem::path& filename);
void readKey(const std::filesystem::path& filename, std::string& key);

bool askOverwrite();
bool isInteractive();

enum class Operation { Ask, Encrypt, Decrypt, Verify, Info, Cancel };
Operation chooseOperation(bool looksEncrypted);

size_t filenameLimit(const std::filesystem::path& path);
std::filesystem::path availablePath(const std::filesystem::path& path);
std::filesystem::path getOutputFilename(const std::filesystem::path& inputFilename, Operation operation);
std::string getInput(const std::string& prompt);
bool readInputLine(std::string& out, const std::string& prompt, bool masked, size_t limit = 0);
int readImmediateKey();
bool inputClosed();

struct Cancelled {};
void checkCancelled();
void checkDerivationCancelled();
void flushOutput();
std::string humanSize(uintmax_t bytes);
class Progress {
    using Clock = std::chrono::steady_clock;
    const bool interactive = isOutputInteractive();
    const Clock::time_point start = Clock::now();
    Clock::time_point last{};
    bool activeLine = false;
public:
    ~Progress();
    void update(std::streamsize current, std::streamsize total, const std::string& operation);
};

#endif
