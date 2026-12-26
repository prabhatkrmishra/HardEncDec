#include <algorithm>
#include <cctype>
#include <filesystem>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif
#include <fstream>
#include <stdexcept>
#include <iostream>
#include <iomanip>
#include <string>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "EncDecUtils.h"
#include "AtomicOutput.h"

namespace fs = std::filesystem;

std::string utf8(const fs::path& path) {
    const auto bytes = path.u8string();
    return std::string(bytes.begin(), bytes.end());
}

fs::path nativePath(const std::string& text) {
    return fs::path(std::u8string(text.begin(), text.end()));
}

std::string generateRandomPassword(size_t length) {
    static const std::string allowedChars =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789"
        "!@#$%^&*()-_=+[]{}|;:'\",.<>/?`~";

    // A newline in the charset would be silently truncated by readKey, so the key
    // typed back would never match the key on disk.
    if (allowedChars.empty() || allowedChars.size() > 256 ||
        allowedChars.find('\n') != std::string::npos ||
        allowedChars.find('\r') != std::string::npos) {
        throw std::runtime_error("Password character set is invalid");
    }

    std::string password;
    password.reserve(length);

    while (password.size() < length) {
        unsigned char buf[64];
        size_t want = std::min(sizeof(buf), length - password.size());
        if (RAND_bytes(buf, static_cast<int>(want)) != 1) {
            throw std::runtime_error("Random number generation failed");
        }
        for (size_t i = 0; i < want; ++i) {
            // 256 is not a multiple of the set size, so taking a plain modulo would
            // make the first characters measurably more likely than the rest.
            if (buf[i] >= allowedChars.size()) continue;
            password.push_back(allowedChars[buf[i]]);
        }
    }
    return password;
}

void saveKey(const std::string& key, const fs::path& filename) {
    if (inspectFile(filename)) throw std::runtime_error("Key already exists: " + utf8(filename));
    AtomicOutput out(filename, std::nullopt);
    out.write(key.data(), key.size());
    out.commit();
}

std::string readKey(const fs::path& filename) {
    std::ifstream in(filename, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Cannot open file for reading: " + utf8(filename));
    }

    std::string key;
    if (!std::getline(in, key) || in.bad()) throw std::runtime_error("Could not read key file: " + utf8(filename));
    in.close();

    // A key file written on Windows keeps its CR, which would become part of the
    // password here and make every decryption fail.
    while (!key.empty() && (key.back() == '\r' || key.back() == '\n')) {
        key.pop_back();
    }

    if (key.empty()) {
        throw std::runtime_error("Key file is empty: " + utf8(filename));
    }

    return key;
}


Operation chooseOperation(bool looksEncrypted) {
    if (looksEncrypted) {
        std::cout << "This file resembles a HardEncDec encrypted file.\n";
    }
    for (;;) {
        std::cout << "Encrypt, decrypt or cancel? "
                  << (looksEncrypted ? "[e/D/c]: " : "[E/d/c]: ") << std::flush;
        int ch = readImmediateKey();
        std::cout << '\n';
        switch (ch) {
        case '\r': return looksEncrypted ? Operation::Decrypt : Operation::Encrypt;
        case 'e': case 'E': return Operation::Encrypt;
        case 'd': case 'D': return Operation::Decrypt;
        case 'c': case 'C': case -1: return Operation::Cancel;
        default: std::cout << "Choose e, d, c or press Enter for the default.\n";
        }
    }
}

bool isInteractive() {
#ifdef _WIN32
    DWORD mode;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

// Keep echo disabled for the entire prompt, including pasted passwords.
class ConsoleInput {
public:
    ConsoleInput() {
        if (!interactive) return;
#ifdef _WIN32
        if (!GetConsoleMode(handle, &saved) ||
            !SetConsoleMode(handle, saved & ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))) {
            throw std::runtime_error("Cannot configure console input");
        }
#else
        if (tcgetattr(STDIN_FILENO, &saved)) throw std::runtime_error("Cannot read terminal settings");
        auto mode = saved;
        mode.c_lflag &= ~(ICANON | ECHO | ISIG);
        mode.c_cc[VMIN] = 1;
        mode.c_cc[VTIME] = 0;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &mode)) throw std::runtime_error("Cannot configure terminal");
#endif
    }

    ~ConsoleInput() {
        if (!interactive) return;
#ifdef _WIN32
        SetConsoleMode(handle, saved);
#else
        tcsetattr(STDIN_FILENO, TCSANOW, &saved);
#endif
    }

    int next() {
        if (!interactive) {
            int ch = std::cin.get();
            if (ch == '\r' && std::cin.peek() == '\n') std::cin.get();
            return ch;
        }
#ifdef _WIN32
        if (pos == count) {
            wchar_t units[2];
            DWORD n;
            if (!ReadConsoleW(handle, units, 1, &n, nullptr) || !n) return EOF;
            if (units[0] >= 0xd800 && units[0] <= 0xdbff) {
                if (!ReadConsoleW(handle, units + 1, 1, &n, nullptr) || !n) return EOF;
                n = 2;
            }
            count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, units, n, bytes, sizeof(bytes), nullptr, nullptr);
            if (!count) throw std::runtime_error("Invalid Unicode input");
            pos = 0;
        }
        return static_cast<unsigned char>(bytes[pos++]);
#else
        unsigned char ch;
        return ::read(STDIN_FILENO, &ch, 1) == 1 ? ch : EOF;
#endif
    }

private:
    bool interactive = isInteractive();
#ifdef _WIN32
    HANDLE handle = GetStdHandle(STD_INPUT_HANDLE);
    DWORD saved{};
    char bytes[4]{};
    int pos = 0, count = 0;
#else
    termios saved{};
#endif
};

static bool g_inputClosed = false;

bool inputClosed() {
    return g_inputClosed;
}

int readImmediateKey() {
    ConsoleInput input;
    int ch = input.next();
    if (ch == EOF || ch == 3 || ch == 4) {
        g_inputClosed = true;
        return -1;
    }
    return ch == '\n' ? '\r' : ch;
}

bool readInputLine(std::string& out, const std::string& prompt, bool masked) {
    out.clear();
    ConsoleInput input;
    std::cout << prompt << std::flush;
    const bool echo = isInteractive();
    for (;;) {
        int ch = input.next();
        if (ch == EOF || ch == 3 || ch == 4) {
            g_inputClosed = true;
            std::cout << std::endl;
            return false;
        }
        if (ch == '\r' || ch == '\n') {
            std::cout << std::endl;
            return true;
        }
        if (ch == 8 || ch == 127) {
            if (!out.empty()) {
                auto start = out.size() - 1;
                while (start && (out[start] & 0xc0) == 0x80) --start;
                OPENSSL_cleanse(out.data() + start, out.size() - start);
                out.resize(start);
                if (echo && masked) std::cout << "\b \b" << std::flush;
                if (echo && !masked) std::cout << "\r\033[2K" << prompt << out << std::flush;
            }
            continue;
        }

        // Accept one complete UTF-8 scalar at a time. Reject invalid sequences
        // rather than silently changing a path or the password bytes.
        if (ch < 32 || (ch >= 128 && ch < 194) || ch > 244) {
            g_inputClosed = true;
            throw std::runtime_error("Unsupported control character or invalid UTF-8 input");
        }
        const int length = ch < 128 ? 1 : ch < 224 ? 2 : ch < 240 ? 3 : 4;
        const auto start = out.size();
        out.push_back(static_cast<char>(ch));
        for (int i = 1; i < length; ++i) {
            int c = input.next();
            if (c < 128 || c > 191 || (i == 1 && ((ch == 224 && c < 160) ||
                (ch == 237 && c >= 160) || (ch == 240 && c < 144) || (ch == 244 && c >= 144)))) {
                g_inputClosed = true;
                throw std::runtime_error("Invalid UTF-8 input");
            }
            out.push_back(static_cast<char>(c));
        }
        if (echo) {
            if (masked) std::cout << '*';
            else std::cout.write(out.data() + start, length);
            std::cout.flush();
        }
    }
}

std::string getInput(const std::string& prompt) {
    std::string input;
    if (!readInputLine(input, prompt, false)) return {};
    return input;
}

bool askOverwrite() {
    // One keypress, matching the menu. Only free text needs Enter.
    while (true) {
        std::cout << "=> Output file exists. Overwrite? (y/n): " << std::flush;
        int ch = readImmediateKey();
        if (ch < 0) return false;
        char c = static_cast<char>(ch);
        if (c == 'y' || c == 'Y' || c == 'n' || c == 'N') {
            std::cout << c << std::endl;
            return (c == 'y' || c == 'Y');
        }
        std::cout << "\nInvalid choice. Press y or n." << std::endl;
    }
}

fs::path getOutputFilename(const fs::path& inputFilename, Operation operation) {
    if (operation == Operation::Encrypt) return fs::path(inputFilename).concat(".enc");

    // Strip only a suffix on the basename. A literal ".enc" has no stem to restore.
    std::filesystem::path path(inputFilename);
    std::string extension = utf8(path.extension());
    std::transform(extension.begin(), extension.end(), extension.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (extension == ".enc" && path.stem() != "." && path.stem() != "..") {
        return path.replace_extension();
    }
    return fs::path(inputFilename).concat(".decrypted");
}

void showProgress(std::streamsize current, std::streamsize total, const std::string& operation) {
    const bool interactive = isInteractive();
    if (!interactive && current != total) return;
    const double fraction = total ? static_cast<double>(current) / total : 1.0;
    const int filled = static_cast<int>(fraction * 30);
    std::cout << (interactive ? "\r[" : "[") << operation << "] [" << std::string(filled, '#') << std::string(30 - filled, '-')
              << "] " << std::setw(3) << static_cast<int>(fraction * 100) << "% ("
              << current << "/" << total << " bytes)" << std::flush;
    if (current == total) std::cout << std::endl;
}
