#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <memory>
#include <stdexcept>
#include <cstdint>
#include <cstdio>
#include <climits>
#include <clocale>
#include <filesystem>

#include "EncDecUtils.h"
#include "FileFormat.h"
#include "AtomicOutput.h"
#include <algorithm>

namespace fs = std::filesystem;

// Zeroes itself on destruction, so the derived key and plaintext chunks do not
// survive in freed heap when an error aborts the operation part way through.
class SecretBuffer {
public:
    SecretBuffer() = default;
    explicit SecretBuffer(size_t n) : data_(n) {}

    ~SecretBuffer() {
        if (!data_.empty()) {
            OPENSSL_cleanse(data_.data(), data_.size());
        }
    }

    unsigned char* data() { return data_.data(); }
    const unsigned char* data() const { return data_.data(); }
    size_t size() const { return data_.size(); }

    SecretBuffer(const SecretBuffer&) = delete;
    SecretBuffer& operator=(const SecretBuffer&) = delete;

    SecretBuffer(SecretBuffer&& other) noexcept : data_(std::move(other.data_)) {}

private:
    std::vector<unsigned char> data_;
};

class SecureString {
public:
    std::string value;
    SecureString() = default;
    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;
    ~SecureString() { clear(); }

    void clear() {
        OPENSSL_cleanse(value.data(), value.size());
        value.clear();
    }
};

static void handleOpenSSLError(const std::string& operation) {
    char errorBuf[256];
    ERR_error_string_n(ERR_get_error(), errorBuf, sizeof(errorBuf));
    throw std::runtime_error(operation + " failed: " + std::string(errorBuf));
}

static SecretBuffer deriveKey(const SecureString& password, const format::Header& header) {
    if (password.value.size() > INT_MAX) throw std::runtime_error("Password exceeds OpenSSL length limit");
    std::cout << "Deriving key..." << std::endl;
    SecretBuffer key(AES_KEYLEN);

    if (!PKCS5_PBKDF2_HMAC(password.value.c_str(), static_cast<int>(password.value.size()),
        header.salt(), SALT_SIZE,
        header.legacy() ? 100000000 : PBKDF2_ITERATIONS, EVP_sha256(),
        static_cast<int>(key.size()), key.data())) {
        handleOpenSSLError("Key derivation");
    }
    return key;
}

static bool getPassword(const std::string& operation, SecureString& password, bool confirm) {
    for (;;) {
        password.clear();
        if (!readInputLine(password.value, "Enter password for " + operation + ": ", true)) return false;
        if (password.value.empty()) {
            if (!isInteractive()) throw std::runtime_error("Password cannot be empty");
            std::cerr << "Password cannot be empty. Please try again.\n";
            continue;
        }
        if (!confirm) return true;
        SecureString second;
        if (!readInputLine(second.value, "Confirm password for " + operation + ": ", true)) return false;
        if (password.value == second.value) return true;
        if (!isInteractive()) throw std::runtime_error("Passwords do not match");
        std::cerr << "Passwords do not match. Please try again.\n";
    }
}

static std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
createCipherContext(const format::Header& header, const SecureString& password, int encrypt) {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
        ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);

    if (!ctx) {
        throw std::runtime_error("[ERROR] Failed to create cipher context");
    }

    SecretBuffer key = deriveKey(password, header);
    if (!EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), header.iv(), encrypt)) {
        handleOpenSSLError("Cipher initialization");
    }

    int len;
    if (!header.legacy() && !EVP_CipherUpdate(ctx.get(), nullptr, &len,
        header.bytes.data(), static_cast<int>(header.bytes.size()))) {
        handleOpenSSLError("Header authentication");
    }
    return ctx;
}

static void transformData(std::ifstream& input, std::streamsize size, AtomicOutput& output,
    EVP_CIPHER_CTX* ctx, const std::string& operation) {
    SecretBuffer buffer(BUFFER_SIZE);
    SecretBuffer result(BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH);
    std::streamsize total = 0;
    if (!size) showProgress(0, 0, operation);
    while (total < size) {
        const auto count = std::min<std::streamsize>(size - total, BUFFER_SIZE);
        format::readExact(input, buffer.data(), count);
        int len;
        if (!EVP_CipherUpdate(ctx, result.data(), &len, buffer.data(), static_cast<int>(count))) {
            handleOpenSSLError(operation);
        }
        output.write(result.data(), len);
        total += count;
        showProgress(total, size, operation);
    }
}

static void aesEncryptFile(std::ifstream& inputFile, std::streamsize fileSize,
    AtomicOutput& output, const SecureString& password, const std::string& basename) {
    const auto header = format::create(basename.size());
    output.write(header.bytes.data(), header.bytes.size());
    auto ctx = createCipherContext(header, password, 1);

    SecretBuffer encryptedBuffer(basename.size() + EVP_MAX_BLOCK_LENGTH);
    int len;
    // The basename shares the encrypted payload and tag with the file data.
    if (!EVP_CipherUpdate(ctx.get(), encryptedBuffer.data(), &len,
        reinterpret_cast<const unsigned char*>(basename.data()), static_cast<int>(basename.size()))) {
        handleOpenSSLError("Filename encryption");
    }
    output.write(encryptedBuffer.data(), len);

    transformData(inputFile, fileSize, output, ctx.get(), "Encryption");

    // Finalize encryption
    if (!EVP_CipherFinal_ex(ctx.get(), encryptedBuffer.data(), &len)) {
        throw std::runtime_error("[ERROR] Encryption finalization failed");
    }
    output.write(encryptedBuffer.data(), len);

    // Get and write authentication tag
    unsigned char tag[TAG_SIZE];
    if (!EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag)) {
        throw std::runtime_error("[ERROR] Failed to get authentication tag");
    }
    output.write(tag, TAG_SIZE);
}

static SecretBuffer aesDecryptFile(std::ifstream& inputFile, std::streamsize fileSize,
    AtomicOutput& output, const SecureString& password, const format::Header& header) {
    const auto payloadSize = fileSize - static_cast<std::streamsize>(
        header.bytes.size() + header.nameLength + TAG_SIZE);
    auto ctx = createCipherContext(header, password, 0);

    SecretBuffer buffer(header.nameLength);
    int len;
    SecretBuffer name(header.nameLength + EVP_MAX_BLOCK_LENGTH);
    if (header.nameLength) {
        format::readExact(inputFile, buffer.data(), header.nameLength);
        if (!EVP_CipherUpdate(ctx.get(), name.data(), &len, buffer.data(),
            static_cast<int>(header.nameLength)) || len != static_cast<int>(header.nameLength)) {
            throw std::runtime_error("Failed to decrypt filename");
        }
    }

    transformData(inputFile, payloadSize, output, ctx.get(), "Decryption");

    unsigned char tag[TAG_SIZE];
    format::readExact(inputFile, tag, TAG_SIZE);

    // Set tag for verification
    if (!EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, TAG_SIZE, tag)) {
        throw std::runtime_error("[ERROR] Failed to set authentication tag");
    }

    std::cout << "Verifying authentication tag..." << std::endl;
    SecretBuffer decryptedBuffer(EVP_MAX_BLOCK_LENGTH);
    int finalLen;
    if (!EVP_CipherFinal_ex(ctx.get(), decryptedBuffer.data(), &finalLen)) {
        throw std::runtime_error("[ERROR] Decryption failed. Wrong password or tampered file.");
    }

    output.write(decryptedBuffer.data(), finalLen);
    return name;
}

static void displayOriginalName(const SecretBuffer& name, size_t size) {
    // Display only after authentication. Never use the stored name as a path.
    if (size) {
        SecureString text;
        text.value.assign(reinterpret_cast<const char*>(name.data()), size);
        for (auto& c : text.value) {
            if (static_cast<unsigned char>(c) < 32 || c == 127) c = '?';
        }
        std::cout << "\nOriginal filename: " << text.value;
    }
}

static void showHeader() {
    if (isInteractive()) std::cout << "\033[2J\033[H" << std::flush;
    std::cout << "HardEncDec 4 | AES-256-GCM file encryption" << std::endl;
    std::cout << "===========================================" << std::endl;
    std::cout << std::endl;
}

static unsigned int showMenu() {
    showHeader();
    std::cout << "1. Generate password key" << std::endl;
    std::cout << "2. Encrypt/Decrypt a file" << std::endl;
    std::cout << "0. Exit" << std::endl;
    std::cout << std::endl;
    std::cout << "Choose option (0-2): " << std::flush;

    while (true) {
        int ch = readImmediateKey();
        if (ch < 0) return 0;
        if (ch >= '0' && ch <= '2') {
            std::cout << static_cast<char>(ch) << std::endl;
            return static_cast<unsigned int>(ch - '0');
        }
        std::cout << "\nInvalid option. Press 0, 1 or 2." << std::endl;
        std::cout << "Choose option (0-2): " << std::flush;
    }
}

struct Options {
    Operation operation = Operation::Ask;
    fs::path input, output, key;
    bool password = false, overwrite = false, generate = false;
};

static void usage() {
    std::cout << "HardEncDec 4\n"
        "  HardEncDec [--encrypt|--decrypt] [--output PATH] [--key-file PATH|--password]\n"
        "             [--overwrite] [--] FILE\n"
        "  HardEncDec --generate-key [--output PATH]\n"
        "  HardEncDec --help\n"
        "With no arguments, open the menu. Passwords are read from standard input.\n";
}

static Options parseOptions(const std::vector<std::string>& args) {
    Options options;
    bool literal = false;
    for (size_t i = 0; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (literal || !arg.starts_with("--")) {
            if (!options.input.empty() || arg.empty()) throw std::runtime_error("Expected one input file");
            options.input = nativePath(arg);
        } else if (arg == "--") {
            literal = true;
        } else if (arg == "--encrypt" || arg == "--decrypt") {
            if (options.operation != Operation::Ask) throw std::runtime_error("Choose one operation");
            options.operation = arg == "--encrypt" ? Operation::Encrypt : Operation::Decrypt;
        } else if (arg == "--output" || arg == "--key-file") {
            auto& path = arg == "--output" ? options.output : options.key;
            if (!path.empty() || ++i >= args.size() || args[i].empty() || args[i].starts_with("--")) {
                throw std::runtime_error("Expected one path for " + arg);
            }
            path = nativePath(args[i]);
        } else if (arg == "--generate-key") options.generate = true;
        else if (arg == "--password") options.password = true;
        else if (arg == "--overwrite") options.overwrite = true;
        else throw std::runtime_error("Unknown option: " + arg);
    }
    if (options.generate) {
        if (options.overwrite || options.password || !options.key.empty() ||
            !options.input.empty() || options.operation != Operation::Ask) {
            throw std::runtime_error("Only --output can accompany --generate-key");
        }
    } else {
        if (!isInteractive() && options.password && options.operation == Operation::Ask) {
            throw std::runtime_error("Specify --encrypt or --decrypt with redirected --password input");
        }
        if (options.input.empty()) throw std::runtime_error("Missing input file. See --help");
        if (options.password && !options.key.empty()) throw std::runtime_error("Choose one password source");
    }
    return options;
}

static bool chooseCredentials(Options& options) {
    if (options.password || !options.key.empty()) return true;
    std::cout << "Default key: " << utf8(fs::absolute("password.key")) << '\n';
    for (;;) {
        std::cout << "Password, default key, other key file or cancel? [p/k/f/c]: " << std::flush;
        int ch = readImmediateKey();
        std::cout << '\n';
        switch (ch) {
        case 'p': case 'P': options.password = true; return true;
        case 'k': case 'K': options.key = "password.key"; return true;
        case 'f': case 'F':
            options.key = nativePath(getInput("Key file path: "));
            return !options.key.empty();
        case 'c': case 'C': case -1: return false;
        }
    }
}

static void pauseForKey() {
    if (!isInteractive() || inputClosed()) return;
    std::cout << "\nPress any key to continue..." << std::endl;
    readImmediateKey();
}

static bool processFile(Options options) {
    const auto& filename = options.input;
    const auto initial = inspectFile(filename, true);
    if (!initial) throw std::runtime_error("File not found: " + utf8(filename));
    std::ifstream input(filename, std::ios::binary | std::ios::ate);
    if (!input) throw std::runtime_error("Cannot open input: " + utf8(filename));
    const std::streamsize size = input.tellg();
    if (size < 0 || !input.seekg(0)) throw std::runtime_error("Cannot seek input: " + utf8(filename));
    if (initial->size != static_cast<uintmax_t>(size)) throw std::runtime_error("Input size changed");
    const bool encryptedHint = format::looksEncrypted(input, size);

    std::cout << "Input: " << utf8(filename) << std::endl;
    auto operation = options.operation;
    if (operation == Operation::Ask) operation = chooseOperation(encryptedHint);
    if (operation == Operation::Cancel) return false;

    format::Header header;
    if (operation == Operation::Decrypt) {
        header = format::read(input, size);
    } else if (encryptedHint) {
        std::cerr << "Warning: this file may already be encrypted.\n";
    }

    const bool encrypt = operation == Operation::Encrypt;
    const std::string label = encrypt ? "Encryption" : "Decryption";
    std::cout << label << " (v" << (encrypt || !header.legacy() ? 4 : 3) << ")\n";
    if (options.output.empty()) {
        options.output = getOutputFilename(filename, operation);
        if (isInteractive() && options.operation == Operation::Ask) {
            auto path = getInput("Output path [Enter for " + utf8(options.output) + "]: ");
            if (inputClosed()) return false;
            if (!path.empty()) options.output = nativePath(path);
        }
    }
    const auto& target = options.output;
    std::cout << "Output: " << utf8(target) << std::endl;
    const auto expected = inspectFile(target);
    if (expected && fs::equivalent(filename, target)) {
        throw std::runtime_error("Destination refers to the input file");
    }
    if (expected && !options.overwrite) {
        if (!isInteractive() && (options.password || !options.key.empty())) {
            throw std::runtime_error("Output exists. Choose another --output path or use --overwrite");
        }
        if (!askOverwrite()) return false;
    }
    if (!chooseCredentials(options)) return false;
    SecureString password;
    std::optional<FileState> keyState;
    if (options.password) {
        if (!getPassword(label, password, encrypt)) return false;
    } else {
        std::cout << "Key file: " << utf8(fs::absolute(options.key)) << std::endl;
        keyState = inspectFile(options.key, true);
        if (!keyState) throw std::runtime_error("Key file not found: " + utf8(options.key));
        if (expected && fs::equivalent(options.key, target)) {
            throw std::runtime_error("Destination refers to the active key file");
        }
        password.value = readKey(options.key);
    }

    AtomicOutput output(target, expected);
    auto publish = [&]() {
        if (input.peek() != EOF || !input.eof() || input.bad() || inspectFile(filename, true) != initial) {
            throw std::runtime_error("Input changed or could not be read completely");
        }
        if (keyState && inspectFile(options.key, true) != keyState) {
            throw std::runtime_error("Key file changed during operation");
        }
        output.commit();
    };
    if (encrypt) {
        aesEncryptFile(input, size, output, password, utf8(filename.filename()));
        publish();
    } else {
        auto name = aesDecryptFile(input, size, output, password, header);
        publish();
        displayOriginalName(name, header.nameLength);
    }
    std::cout << "\n[DONE] " << label << " successful! File saved as: " << utf8(target) << std::endl;
    return true;
}

static void generateKey(const fs::path& filename) {
    SecureString key;
    key.value = generateRandomPassword(64);
    saveKey(key.value, filename);
    std::cout << "Key saved to " << utf8(fs::absolute(filename)) << "\nStore this file securely!\n";
}

static int run(const std::vector<std::string>& args) {
    if (args.size() == 1 && args[0] == "--help") {
        usage();
        return 0;
    }
    if (!args.empty()) {
        const auto options = parseOptions(args);
        if (options.generate) {
            generateKey(options.output.empty() ? fs::path("password.key") : options.output);
            return 0;
        }
        const bool done = processFile(options);
        if (!done) std::cerr << "Cancelled.\n";
        if (done && options.operation == Operation::Ask) pauseForKey();
        return done ? 0 : 2;
    }

    int status = 0;
    while (!inputClosed()) {
        const auto option = showMenu();
        if (option == 0) break;
        try {
            if (option == 1) {
                const auto name = getInput("New key path [Enter for password.key]: ");
                if (inputClosed()) return 2;
                generateKey(name.empty() ? fs::path("password.key") : nativePath(name));
            } else {
                Options options;
                options.input = nativePath(getInput("Enter file path: "));
                if (options.input.empty() || !processFile(options)) {
                    status = 2;
                    continue;
                }
            }
        } catch (const std::exception& ex) {
            std::cerr << "Error: " << ex.what() << std::endl;
            status = 1;
        }
        pauseForKey();
    }
    return status;
}

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
struct ConsoleOutput {
    UINT codePage = GetConsoleOutputCP();
    HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode{};
    bool console = GetConsoleMode(handle, &mode) != 0;
    ConsoleOutput() {
        if (console) {
            SetConsoleOutputCP(CP_UTF8);
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
    ~ConsoleOutput() {
        if (console) {
            SetConsoleMode(handle, mode);
            SetConsoleOutputCP(codePage);
        }
    }
};
int wmain(int argc, wchar_t* argv[]) {
    ConsoleOutput console;
#else
int main(int argc, char* argv[]) {
    std::setlocale(LC_CTYPE, ""); // Use the terminal locale for UTF-8 cell widths.
#endif
    try {
        std::vector<std::string> args;
        for (int i = 1; i < argc; ++i) args.push_back(utf8(fs::path(argv[i])));
        return run(args);
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << std::endl;
        if (argc == 2 && argv[1][0] != '-') pauseForKey();
        return 1;
    }
}
