#pragma once

#ifndef ENCDEC_UTILS_H
#define ENCDEC_UTILS_H

#include <cstdint>
#include <iosfwd>
#include <string>

// Encryption constants
constexpr int PBKDF2_ITERATIONS = 100000000; // 100 million iterations
const int AES_KEYLEN = 32;
const int AES_IVLEN = 12;
const int SALT_SIZE = 16;
const int TAG_SIZE = 16;
const size_t BUFFER_SIZE = 512 * 1024; // 512KB
constexpr uint8_t FILE_VERSION = 4;

std::string generateRandomPassword(size_t length = 64);

void saveKey(const std::string& key, const std::string& filename = "password.key");
std::string readKey(const std::string& filename = "password.key");

bool fileExists(const std::string& filename);
bool askOverwrite(const std::string& filename);
enum class Operation { Ask, Encrypt, Decrypt, Cancel };
Operation chooseOperation(bool looksEncrypted);

std::string getOutputFilename(const std::string& inputFilename, Operation operation);
std::string getInput(const std::string& prompt);
bool readInputLine(std::string& out, const std::string& prompt, bool masked);
int readImmediateKey();
bool inputClosed();

void showProgress(std::streamsize current, std::streamsize total, const std::string& operation);

#endif
