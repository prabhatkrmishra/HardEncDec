#pragma once

#include "FileFormat.h"
#include <memory>
#include <openssl/evp.h>

class AtomicOutput;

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

// No output is opened during construction. A null sink verifies in memory.
class Cipher {
public:
    Cipher(const format::Header& header, const SecureString& password, bool encrypt);
    void process(std::ifstream& input, std::streamsize payloadSize, AtomicOutput* sink,
                 SecureString& name, const std::string& label);

private:
    const format::Header& header;
    bool encrypt;
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx;
};

struct Cancelled {};
void checkCancelled();
