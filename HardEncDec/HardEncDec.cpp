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
#include <cstring>
#include <sstream>
#include <cctype>
#include <filesystem>

#include "EncDecUtils.h"
#include "FileFormat.h"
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

// Writes to a scratch file beside the target and moves it into place only on commit.
// Opening the target directly truncates it before the password is known to be correct,
// destroying an existing file whenever the operation failed or was interrupted.
class AtomicOutput {
public:
    explicit AtomicOutput(const std::string& targetPath) : targetPath_(targetPath) {
        // A random name keeps concurrent runs from colliding and stops a name planted
        // at the target path from being followed.
        for (int attempt = 0; attempt < 16; ++attempt) {
            unsigned char suffix[8];
            if (RAND_bytes(suffix, sizeof(suffix)) != 1) {
                throw std::runtime_error("[ERROR] Random number generation failed");
            }
            static const char* hex = "0123456789abcdef";
            std::string name;
            for (unsigned char b : suffix) {
                name += hex[b >> 4];
                name += hex[b & 0x0F];
            }
            tempPath_ = targetPath_ + "." + name + ".hedtmp";
            std::error_code existsEc;
            if (!std::filesystem::exists(tempPath_, existsEc)) {
                break;
            }
            tempPath_.clear();
        }
        if (tempPath_.empty()) {
            throw std::runtime_error("[ERROR] Could not create a unique temporary file");
        }

        stream_.open(tempPath_, std::ios::binary | std::ios::trunc);
        if (!stream_) {
            // The destructor does not run for a constructor that throws.
            std::error_code removeEc;
            std::filesystem::remove(tempPath_, removeEc);
            throw std::runtime_error("[ERROR] Could not create temporary file: " + tempPath_);
        }
    }

    ~AtomicOutput() {
        if (!committed_) {
            if (stream_.is_open()) {
                stream_.close();
            }
            std::error_code ec;
            std::filesystem::remove(tempPath_, ec);
        }
    }

    std::ofstream& stream() { return stream_; }

    // Closes the scratch file and moves it over the target, returning the byte count.
    // Throws on any failure, leaving removal of the scratch file to the destructor.
    std::uintmax_t commit() {
        stream_.flush();
        if (!stream_.good()) {
            throw std::runtime_error("[ERROR] Error writing to output file");
        }
        stream_.close();
        if (stream_.fail()) {
            throw std::runtime_error("[ERROR] Error closing output file");
        }

        std::error_code ec;
        std::uintmax_t size = std::filesystem::file_size(tempPath_, ec);
        if (ec) {
            throw std::runtime_error("[ERROR] Could not read output file size: " + tempPath_);
        }

        // std::filesystem::rename replaces an existing target on Windows, which the
        // C rename() does not.
        std::filesystem::rename(tempPath_, targetPath_, ec);
        if (ec) {
            throw std::runtime_error("[ERROR] Could not replace output file: " + targetPath_);
        }

        committed_ = true;
        return size;
    }

    AtomicOutput(const AtomicOutput&) = delete;
    AtomicOutput& operator=(const AtomicOutput&) = delete;

private:
    std::string targetPath_;
    std::string tempPath_;
    std::ofstream stream_;
    bool committed_ = false;
};

static void aesEncryptFile(std::ifstream& inputFile, std::streamsize fileSize,
    const std::string& outputFilename, const SecureString& password, const std::string& basename) {
    const auto header = format::create(basename.size());
    AtomicOutput output(outputFilename);
    std::ofstream& outputFile = output.stream();
    outputFile.write(reinterpret_cast<const char*>(header.bytes.data()), header.bytes.size());
    auto ctx = createCipherContext(header, password, 1);

    SecretBuffer buffer(BUFFER_SIZE);
    SecretBuffer encryptedBuffer(BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH);
    std::streamsize totalRead = 0;
    int len;

    // The basename shares the encrypted payload and tag with the file data.
    if (!EVP_CipherUpdate(ctx.get(), encryptedBuffer.data(), &len,
        reinterpret_cast<const unsigned char*>(basename.data()), static_cast<int>(basename.size()))) {
        handleOpenSSLError("Filename encryption");
    }
    outputFile.write(reinterpret_cast<const char*>(encryptedBuffer.data()), len);

    // Encrypt file data
    std::cout << "\n";
    while (inputFile.read(reinterpret_cast<char*>(buffer.data()), BUFFER_SIZE) || inputFile.gcount() > 0) {
        std::streamsize bytesRead = inputFile.gcount();
        totalRead += bytesRead;

        if (!EVP_CipherUpdate(ctx.get(), encryptedBuffer.data(), &len, buffer.data(), static_cast<int>(bytesRead))) {
            throw std::runtime_error("[ERROR] Encryption update failed");
        }
        outputFile.write(reinterpret_cast<const char*>(encryptedBuffer.data()), len);
        showProgress(totalRead, fileSize, "Encryption");
    }

    // Finalize encryption
    if (!EVP_CipherFinal_ex(ctx.get(), encryptedBuffer.data(), &len)) {
        throw std::runtime_error("[ERROR] Encryption finalization failed");
    }
    outputFile.write(reinterpret_cast<const char*>(encryptedBuffer.data()), len);

    // Get and write authentication tag
    unsigned char tag[TAG_SIZE];
    if (!EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag)) {
        throw std::runtime_error("[ERROR] Failed to get authentication tag");
    }
    outputFile.write(reinterpret_cast<const char*>(tag), TAG_SIZE);

    output.commit();

    std::cout << "\n[DONE] Encryption successful!\n[DONE] File saved as: " << outputFilename << std::endl;
}

static void aesDecryptFile(std::ifstream& inputFile, std::streamsize fileSize,
    const std::string& outputFilename, const SecureString& password, const format::Header& header) {
    const auto payloadSize = fileSize - static_cast<std::streamsize>(
        header.bytes.size() + header.nameLength + TAG_SIZE);
    std::streamsize ciphertextSize = payloadSize;
    auto ctx = createCipherContext(header, password, 0);

    AtomicOutput output(outputFilename);
    std::ofstream& outputFile = output.stream();

    SecretBuffer buffer(BUFFER_SIZE);
    SecretBuffer decryptedBuffer(BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH);
    std::streamsize totalRead = 0;
    int len;

    SecretBuffer name(header.nameLength + EVP_MAX_BLOCK_LENGTH);
    if (header.nameLength) {
        format::readExact(inputFile, buffer.data(), header.nameLength);
        if (!EVP_CipherUpdate(ctx.get(), name.data(), &len, buffer.data(),
            static_cast<int>(header.nameLength)) || len != static_cast<int>(header.nameLength)) {
            throw std::runtime_error("Failed to decrypt filename");
        }
    }

    // Read and decrypt file data in chunks
    std::cout << "\n";
    while (ciphertextSize > 0) {
        std::streamsize readSize = std::min(ciphertextSize, static_cast<std::streamsize>(BUFFER_SIZE));
        inputFile.read(reinterpret_cast<char*>(buffer.data()), readSize);
        std::streamsize bytesRead = inputFile.gcount();

        if (bytesRead <= 0) break;

        // Decrypt the chunk
        if (!EVP_CipherUpdate(ctx.get(), decryptedBuffer.data(), &len, buffer.data(), static_cast<int>(bytesRead))) {
            throw std::runtime_error("[ERROR] Decryption update failed");
        }

        // Write the decrypted chunk
        if (len > 0) {
            outputFile.write(reinterpret_cast<const char*>(decryptedBuffer.data()), len);
        }

        totalRead += bytesRead;
        ciphertextSize -= bytesRead;
        showProgress(totalRead, payloadSize, "Decryption");
    }

    // Read authentication tag (the last TAG_SIZE bytes of the file)
    std::vector<unsigned char> tag(TAG_SIZE);
    inputFile.read(reinterpret_cast<char*>(tag.data()), TAG_SIZE);
    if (inputFile.gcount() != TAG_SIZE) {
        throw std::runtime_error("[ERROR] Invalid authentication tag: expected " +
            std::to_string(TAG_SIZE) + " bytes, got " +
            std::to_string(inputFile.gcount()));
    }

    // Set tag for verification
    if (!EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, TAG_SIZE, tag.data())) {
        throw std::runtime_error("[ERROR] Failed to set authentication tag");
    }

    // Finalize decryption and verify tag
    int finalLen;
    if (!EVP_CipherFinal_ex(ctx.get(), decryptedBuffer.data(), &finalLen)) {
        throw std::runtime_error("[ERROR] Decryption failed. Wrong password or tampered file.");
    }

    // Write any remaining decrypted data
    if (finalLen > 0) {
        outputFile.write(reinterpret_cast<const char*>(decryptedBuffer.data()), finalLen);
    }

    // The tag has verified, so the plaintext is authentic and an empty result is a
    // legitimately empty file rather than a failed decryption.
    const std::uintmax_t decryptedSize = output.commit();

    // Display only after authentication. Never use the stored name as a path.
    if (header.nameLength) {
        std::cout << "\nOriginal filename: ";
        for (size_t i = 0; i < header.nameLength; ++i) {
            const unsigned char c = name.data()[i];
            std::cout << (c < 32 || c == 127 ? '?' : static_cast<char>(c));
        }
    }
    std::cout << "\n[DONE] Decryption successful!\n[DONE] File saved as: " << outputFilename
        << " (" << decryptedSize << " bytes)" << std::endl;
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

// fileExists only accepts regular files, so a rejected path is either missing or a
// directory; say which, because "File not found" on a folder is misleading.
static void reportUnusableInput(const std::string& filename) {
    std::error_code ec;
    if (std::filesystem::is_directory(filename, ec)) {
        std::cout << "Not a regular file: " << filename << std::endl;
    }
    else {
        std::cout << "File not found: " << filename << std::endl;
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
    std::cout << "\nPress any key to continue..." << std::endl;
    readImmediateKey();
}

static void processFile(const std::string& filename, Operation operation = Operation::Ask) {
    std::ifstream input(filename, std::ios::binary | std::ios::ate);
    if (!input) throw std::runtime_error("Cannot open input: " + filename);
    const std::streamsize size = input.tellg();
    if (size < 0 || !input.seekg(0)) throw std::runtime_error("Cannot seek input: " + filename);
    const bool encryptedHint = format::looksEncrypted(input, size);

    showHeader();
    std::cout << "=> [INPUT FILE]: " << filename << std::endl;
    if (operation == Operation::Ask) operation = chooseOperation(encryptedHint);
    if (operation == Operation::Cancel) return;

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

    if (!askOverwrite(outputFilename)) {
        std::cout << "=> Operation cancelled." << std::endl;
        return;
    }

    char choice = readChoiceKey("=> Use (p)assword or (k)ey file? [p/k]: ");
    if (choice == '\0') {
        std::cout << "=> Operation cancelled." << std::endl;
        return;
    }
    std::string passwordSource(1, tolower(choice));

    SecureString password;

    if (passwordSource == "p" || passwordSource == "password") {
        if (!getPassword(label, password)) {
            std::cout << "=> Operation cancelled." << std::endl;
            return;
        }
    }
    else if (passwordSource == "k" || passwordSource == "key") {
        try {
            std::string key = readKey("password.key");
            password.assign(key);
            OPENSSL_cleanse(key.data(), key.size());
        }
        catch (const std::exception& e) {
            std::cout << "Error reading key file: " << e.what() << std::endl;
            std::cout << "Please generate a key first or use password mode." << std::endl;
            pauseForKey();
            return;
        }
    }
    else {
        std::cout << "Invalid choice. Using password mode." << std::endl;
        if (!getPassword(label, password)) {
            std::cout << "=> Operation cancelled." << std::endl;
            return;
        }
    }

    if (password.empty()) {
        std::cout << "Password is empty. Operation cancelled." << std::endl;
        return;
    }

    try {
        if (encrypt) {
            aesEncryptFile(input, size, outputFilename, password, std::filesystem::path(filename).filename().string());
        }
        else {
            aesDecryptFile(input, size, outputFilename, password, header);
        }
    }
    catch (const std::exception& e) {
        std::cout << "Error: " << e.what() << std::endl;
    }

    pauseForKey();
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
            std::string filename = argv[index];
            if (fileExists(filename)) {
                // processFile pauses before returning.
                processFile(filename, operation);
                return 0;
            }
            reportUnusableInput(filename);
            pauseForKey();
            return 0;
        }

        // Interactive mode
        unsigned int option = showMenu();

        while (option != 0 && !inputClosed()) {
            try {
                if (option == 1) {
                    showHeader();
                    std::string key = generateRandomPassword(64);
                    saveKey(key, "password.key");
                    OPENSSL_cleanse(key.data(), key.size());
                    std::cout << "Key saved to password.key" << std::endl;
                    std::cout << "Store this file securely!" << std::endl;
                    pauseForKey();
                }
                else if (option == 2) {
                    showHeader();
                    std::string filename = getInput("Enter file path: ");
                    if (fileExists(filename)) {
                        processFile(filename);
                    }
                    else {
                        reportUnusableInput(filename);
                        pauseForKey();
                    }
                }
                else {
                    std::cout << "Invalid option." << std::endl;
                }
            }
            catch (const std::exception& ex) {
                std::cerr << "Error: " << ex.what() << std::endl;
                pauseForKey();
            }

            option = showMenu();
        }
    }
    catch (const std::exception& ex) {
        std::cerr << "Fatal Error: " << ex.what() << std::endl;
        return 1;
    }

    std::cout << "Goodbye!" << std::endl;
    return 0;
}