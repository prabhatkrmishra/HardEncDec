#include "Crypto.h"
#include "AtomicOutput.h"
#include "CliStyle.h"
#include <algorithm>
#include <bit>
#include <climits>
#include <iostream>
#include <future>
#include <openssl/err.h>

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
    SecretBuffer& operator=(SecretBuffer&& other) noexcept {
        if (this != &other) {
            if (!data_.empty()) {
                OPENSSL_cleanse(data_.data(), data_.size());
            }
            data_ = std::move(other.data_);
        }
        return *this;
    }

private:
    std::vector<unsigned char> data_;
};

static void handleOpenSSLError(const std::string& operation) {
    char errorBuf[256];
    ERR_error_string_n(ERR_get_error(), errorBuf, sizeof(errorBuf));
    throw std::runtime_error(operation + " failed: " + std::string(errorBuf));
}

static SecretBuffer deriveKey(const SecureString& password, const format::Header& header) {
    if (password.value.size() > INT_MAX) throw std::runtime_error("Password exceeds OpenSSL length limit");
    SecretBuffer key(AES_KEYLEN);

    if (!PKCS5_PBKDF2_HMAC(password.value.c_str(), static_cast<int>(password.value.size()),
        header.salt(), SALT_SIZE,
        header.legacy() ? 100000000 : PBKDF2_ITERATIONS, EVP_sha256(),
        static_cast<int>(key.size()), key.data())) {
        handleOpenSSLError("Key derivation");
    }
    return key;
}

Cipher::Cipher(const format::Header& header, const SecureString& password, bool encrypt)
    : header(header), encrypt(encrypt), ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free) {
    if (!ctx) {
        throw std::runtime_error("[ERROR] Failed to create cipher context");
    }

    const bool display = isOutputInteractive();
    if (!display) {
        std::cout << "Deriving key...\n";
        flushOutput();
    }
    const auto start = std::chrono::steady_clock::now();
    auto nextUpdate = start;
    size_t frame = 0;
    auto pending = std::async(std::launch::async, [&]() { return deriveKey(password, header); });
    while (pending.wait_for(std::chrono::milliseconds(50)) == std::future_status::timeout) {
        checkDerivationCancelled();
        const auto now = std::chrono::steady_clock::now();
        if (display && now >= nextUpdate) {
            const double elapsed = std::chrono::duration<double>(now - start).count();
            std::cout << style::clearLine << style::spinnerFrame(frame++)
                      << " Deriving key... " << style::dim(formatDuration(elapsed)) << std::flush;
            nextUpdate = now + std::chrono::milliseconds(100);
        }
    }
    if (display) std::cout << style::clearLine << std::flush;
    SecretBuffer key = pending.get();
    checkDerivationCancelled();
    if (!EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), header.iv(), encrypt)) {
        handleOpenSSLError("Cipher initialization");
    }

    int len;
    if (!header.legacy() && !EVP_CipherUpdate(ctx.get(), nullptr, &len,
        header.bytes.data(), static_cast<int>(header.bytes.size()))) {
        handleOpenSSLError("Header authentication");
    }
}

void Cipher::process(std::ifstream& input, std::streamsize payloadSize, AtomicOutput* sink,
                     SecureString& name, const std::string& label, const FileState& initial) {
    if (encrypt && !sink) throw std::logic_error("Encryption requires an output");
    SecretBuffer buffer(BUFFER_SIZE);
    SecretBuffer result(BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH);
    auto transform = [&](const unsigned char* data, size_t bytes) {
        int length;
        if (!EVP_CipherUpdate(ctx.get(), result.data(), &length, data, static_cast<int>(bytes))
            || length != static_cast<int>(bytes)) {
            handleOpenSSLError(label);
        }
    };
    if (encrypt) sink->write(header.bytes.data(), header.bytes.size());
    SecretBuffer metadata(format::metadataSize);
    if (header.metadata()) {
        if (encrypt) {
            format::putInteger(metadata.data(), std::bit_cast<uint64_t>(initial.modified), 8);
            format::putInteger(metadata.data() + 8, initial.modifiedNanos, 4);
            metadata.data()[12] = initial.access;
            transform(metadata.data(), metadata.size());
            sink->write(result.data(), metadata.size());
        } else {
            format::readExact(input, buffer.data(), metadata.size());
            transform(buffer.data(), metadata.size());
            std::copy_n(result.data(), metadata.size(), metadata.data());
        }
    }
    SecretBuffer original(header.nameLength);
    if (header.nameLength) {
        if (encrypt) {
            transform(reinterpret_cast<const unsigned char*>(name.value.data()), header.nameLength);
            sink->write(result.data(), header.nameLength);
        } else {
            format::readExact(input, buffer.data(), header.nameLength);
            transform(buffer.data(), header.nameLength);
            std::copy_n(result.data(), header.nameLength, original.data());
        }
    }
    Progress progress;
    std::streamsize total = 0;
    if (!payloadSize) progress.update(0, 0, label);
    while (total < payloadSize) {
        checkCancelled();
        const auto count = std::min<std::streamsize>(payloadSize - total, BUFFER_SIZE);
        format::readExact(input, buffer.data(), count);
        transform(buffer.data(), count);
        if (sink) sink->write(result.data(), count);
        total += count;
        progress.update(total, payloadSize, label);
    }
    checkCancelled();
    unsigned char tag[TAG_SIZE];
    if (!encrypt) {
        format::readExact(input, tag, TAG_SIZE);
        if (!EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, TAG_SIZE, tag)) {
            handleOpenSSLError("Setting authentication tag");
        }
        std::cout << style::dim("Verifying authentication tag...") << std::endl;
    }
    int length;
    if (!EVP_CipherFinal_ex(ctx.get(), result.data(), &length)) {
        if (encrypt) handleOpenSSLError("Encryption finalization");
        throw std::runtime_error("Wrong password or tampered file.");
    }
    if (sink) sink->write(result.data(), length);
    if (encrypt) {
        if (!EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag)) {
            handleOpenSSLError("Getting authentication tag");
        }
        sink->write(tag, TAG_SIZE);
    } else if (header.nameLength) {
        if (sink && header.metadata()) {
            sink->restoreMetadata(std::bit_cast<int64_t>(format::getInteger(metadata.data(), 8)),
                static_cast<uint32_t>(format::getInteger(metadata.data() + 8, 4)), metadata.data()[12]);
        }
        name.value.assign(reinterpret_cast<const char*>(original.data()), original.size());
    }
}
