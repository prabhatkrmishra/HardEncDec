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
#include <sstream>
#include <cctype>
#include <filesystem>

#include "EncDecUtils.h"
#include "FileFormat.h"
#include "AtomicOutput.h"
#include <algorithm>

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
private:
    std::vector<char> data;

public:
    SecureString() = default;

    SecureString(const std::string& str) {
        assign(str);
    }

    void assign(const std::string& str) {
        data.assign(str.begin(), str.end());
        data.push_back('\0');
    }

    const char* c_str() const {
        return data.data();
    }

    size_t size() const {
        return data.empty() ? 0 : data.size() - 1;
    }

    bool empty() const {
        return data.size() <= 1;
    }

    ~SecureString() {
        if (!data.empty()) {
            OPENSSL_cleanse(data.data(), data.size());
        }
    }

    // Prevent copying
    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;

    // Allow moving
    SecureString(SecureString&& other) noexcept : data(std::move(other.data)) {}
    SecureString& operator=(SecureString&& other) noexcept {
        if (this != &other) {
            if (!data.empty()) {
                OPENSSL_cleanse(data.data(), data.size());
            }
            data = std::move(other.data);
        }
        return *this;
    }
};

static void handleOpenSSLError(const std::string& operation) {
    char errorBuf[256];
    ERR_error_string_n(ERR_get_error(), errorBuf, sizeof(errorBuf));
    throw std::runtime_error(operation + " failed: " + std::string(errorBuf));
}

static SecretBuffer deriveKey(const SecureString& password, const format::Header& header) {
    if (password.size() > INT_MAX) throw std::runtime_error("Password exceeds OpenSSL length limit");
    SecretBuffer key(AES_KEYLEN);

    if (!PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
        header.salt(), SALT_SIZE,
        header.legacy() ? 100000000 : PBKDF2_ITERATIONS, EVP_sha256(),
        static_cast<int>(key.size()), key.data())) {
        handleOpenSSLError("Key derivation");
    }
    return key;
}

static bool getPassword(const std::string& operation, SecureString& password) {
    std::string tempPassword;
    std::string confirmPassword;

    auto scrub = [&]() {
        OPENSSL_cleanse(tempPassword.data(), tempPassword.size());
        OPENSSL_cleanse(confirmPassword.data(), confirmPassword.size());
    };

    while (true) {
        if (!readInputLine(tempPassword, "=> Enter password for " + operation + ": ", true)) {
            scrub();
            return false;
        }

        if (tempPassword.empty()) {
            scrub();
            std::cout << "Password cannot be empty. Please try again." << std::endl;
            continue;
        }

        if (!readInputLine(confirmPassword, "=> Confirm password for " + operation + ": ", true)) {
            scrub();
            return false;
        }

        if (tempPassword == confirmPassword) {
            break;
        }

        scrub();
        std::cout << "\n[INVALID] Passwords do not match. Please try again.\n" << std::endl;
    }

    password.assign(tempPassword);
    scrub();

    return true;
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

    // Finalize decryption and verify tag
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
        std::cout << "\nOriginal filename: ";
        for (size_t i = 0; i < size; ++i) {
            const unsigned char c = name.data()[i];
            std::cout << (c < 32 || c == 127 ? '?' : static_cast<char>(c));
        }
    }
}

static void showHeader() {
    std::cout << "\033[2J\033[H" << std::flush;
    std::cout << "AES-256-GCM File Encryption/Decryption Tool" << std::endl;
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

// One keypress for a two-way choice, echoed back so the user can see it registered.
static char readChoiceKey(const std::string& prompt) {
    while (true) {
        std::cout << prompt << std::flush;
        int ch = readImmediateKey();
        if (ch < 0) return '\0';
        char c = static_cast<char>(ch);
        if (c == 'p' || c == 'P' || c == 'k' || c == 'K') {
            std::cout << c << std::endl;
            return c;
        }
        std::cout << "\nInvalid choice. Press p or k." << std::endl;
    }
}

// The menu clears the screen on every redraw, so anything worth reading gets a beat
// to be read first. Cancellations are skipped; the user just made that choice.
static void pauseForKey() {
    if (!isInteractive()) return;
    std::cout << "\nPress any key to continue..." << std::endl;
    readImmediateKey();
}

static bool processFile(const std::string& filename, Operation operation = Operation::Ask) {
    const auto initial = inspectFile(filename, true);
    if (!initial) throw std::runtime_error("File not found: " + filename);
    std::ifstream input(filename, std::ios::binary | std::ios::ate);
    if (!input) throw std::runtime_error("Cannot open input: " + filename);
    const std::streamsize size = input.tellg();
    if (size < 0 || !input.seekg(0)) throw std::runtime_error("Cannot seek input: " + filename);
    if (initial->size != static_cast<uintmax_t>(size)) throw std::runtime_error("Input size changed");
    const bool encryptedHint = format::looksEncrypted(input, size);

    showHeader();
    std::cout << "=> [INPUT FILE]: " << filename << std::endl;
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
    std::string outputFilename = getOutputFilename(filename, operation);
    std::cout << "=> [OPERATION]: " << label << std::endl;
    std::cout << "=> [OUTPUT FILE]: " << outputFilename << std::endl;
    std::cout << std::endl;

    const auto expected = inspectFile(outputFilename);
    if (expected && std::filesystem::equivalent(filename, outputFilename)) {
        throw std::runtime_error("Destination refers to the input file");
    }
    if (expected && !askOverwrite()) return false;

    const char choice = readChoiceKey("=> Use (p)assword or (k)ey file? [p/k]: ");
    if (!choice) return false;
    SecureString password;
    std::optional<FileState> keyState;
    if (choice == 'p' || choice == 'P') {
        if (!getPassword(label, password)) return false;
    } else {
        keyState = inspectFile("password.key", true);
        if (!keyState) throw std::runtime_error("Cannot find a regular password.key file");
        if (expected && std::filesystem::equivalent("password.key", outputFilename)) {
            throw std::runtime_error("Destination refers to the active key file");
        }
        std::string key = readKey();
        password.assign(key);
        OPENSSL_cleanse(key.data(), key.size());
    }

    AtomicOutput output(outputFilename, expected);
    auto publish = [&]() {
        if (input.peek() != EOF || !input.eof() || input.bad() || inspectFile(filename, true) != initial) {
            throw std::runtime_error("Input changed or could not be read completely");
        }
        if (keyState && inspectFile("password.key", true) != keyState) {
            throw std::runtime_error("Key file changed during operation");
        }
        output.commit();
    };
    if (encrypt) {
        aesEncryptFile(input, size, output, password, std::filesystem::path(filename).filename().string());
        publish();
    } else {
        auto name = aesDecryptFile(input, size, output, password, header);
        publish();
        displayOriginalName(name, header.nameLength);
    }
    std::cout << "\n[DONE] " << label << " successful! File saved as: " << outputFilename << std::endl;
    return true;
}

static void generateKey() {
    const std::string filename = "password.key";
    std::string key = generateRandomPassword(64);
    try {
        saveKey(key, filename);
    } catch (...) {
        OPENSSL_cleanse(key.data(), key.size());
        throw;
    }
    OPENSSL_cleanse(key.data(), key.size());
    std::cout << "Key saved to " << filename << "\nStore this file securely!\n";
}

int main(int argc, char* argv[]) {
    try {
        // If file is dropped on executable or provided as argument
        if (argc > 1) {
            Operation operation = Operation::Ask;
            int index = 1;
            const std::string first = argv[index];
            if (first == "--decrypt" || first == "--encrypt") {
                operation = first == "--decrypt" ? Operation::Decrypt : Operation::Encrypt;
                ++index;
            }
            if (index < argc && std::string(argv[index]) == "--") ++index;
            else if (index < argc && std::string(argv[index]).starts_with("--")) {
                throw std::runtime_error("Unexpected option: " + std::string(argv[index]));
            }
            if (argc - index != 1) {
                throw std::runtime_error("Usage: HardEncDec [--encrypt|--decrypt] [--] FILE");
            }
            const bool done = processFile(argv[index], operation);
            pauseForKey();
            return done ? 0 : 2;
        }

        int status = 0;
        while (!inputClosed()) {
            const auto option = showMenu();
            if (option == 0) break;
            try {
                if (option == 1) {
                    showHeader();
                    generateKey();
                } else if (!processFile(getInput("Enter file path: "))) {
                    status = 2;
                    continue;
                }
            } catch (const std::exception& ex) {
                std::cerr << "Error: " << ex.what() << std::endl;
                status = 1;
            }
            pauseForKey();
        }
        return status;
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << std::endl;
        pauseForKey();
        return 1;
    }
}
