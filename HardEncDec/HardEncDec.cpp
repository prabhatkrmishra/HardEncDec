#include "Crypto.h"
#include "AtomicOutput.h"
#include "Version.h"
#include <climits>
#include <charconv>
#include <iomanip>
#include <sstream>
#include <atomic>
#include <csignal>
#include <clocale>
#include <iostream>
#include <algorithm>

namespace fs = std::filesystem;

static_assert(std::atomic<bool>::is_always_lock_free);
static std::atomic<bool> interrupted{false};
static void interrupt(int) { interrupted = 1; }

void checkCancelled() {
    if (interrupted) throw Cancelled{};
}

class InterruptGuard {
    using Handler = void (*)(int);
    Handler previous;
public:
    InterruptGuard() {
        interrupted = 0;
        previous = std::signal(SIGINT, interrupt);
        if (previous == SIG_ERR) throw std::runtime_error("Cannot install interrupt handler");
    }
    ~InterruptGuard() { std::signal(SIGINT, previous); interrupted = 0; }
};

static bool getPassword(const std::string& operation, SecureString& password, bool confirm, size_t limit) {
    for (;;) {
        password.clear();
        if (!readInputLine(password.value, "Enter password for " + operation + ": ", true, limit)) return false;
        if (password.value.empty()) {
            if (!isInteractive()) throw std::runtime_error("Password cannot be empty");
            std::cerr << "Password cannot be empty. Please try again.\n";
            continue;
        }
        if (!confirm) return true;
        SecureString second;
        if (!readInputLine(second.value, "Confirm password for " + operation + ": ", true, limit)) return false;
        if (password.value == second.value) return true;
        if (!isInteractive()) throw std::runtime_error("Passwords do not match");
        std::cerr << "Passwords do not match. Please try again.\n";
    }
}

static void showHeader() {
    if (isInteractive()) std::cout << "\033[2J\033[H" << std::flush;
    std::cout << "HardEncDec " << APP_VERSION << " | AES-256-GCM file encryption" << std::endl;
    std::cout << "===========================================" << std::endl;
    std::cout << std::endl;
}

static unsigned int showMenu() {
    showHeader();
    std::cout << "1. Generate password key" << std::endl;
    std::cout << "2. Encrypt, decrypt, verify or inspect a file" << std::endl;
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
    bool password = false, overwrite = false, generate = false, restore = false;
    size_t limit = 0;
};

static void usage() {
    std::cout << "HardEncDec " << APP_VERSION << "\n"
        "  HardEncDec [--encrypt|--decrypt|--verify|--info] [--output PATH] [--key-file PATH|--password]\n"
        "             [--overwrite] [--restore-name] [--max-password-bytes N] [--] FILE\n"
        "  HardEncDec --generate-key [--output PATH]\n"
        "  HardEncDec --version | --help\n"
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
        } else if (arg == "--encrypt" || arg == "--decrypt" || arg == "--verify" || arg == "--info") {
            if (options.operation != Operation::Ask) throw std::runtime_error("Choose one operation");
            if (arg == "--encrypt") options.operation = Operation::Encrypt;
            if (arg == "--decrypt") options.operation = Operation::Decrypt;
            if (arg == "--verify") options.operation = Operation::Verify;
            if (arg == "--info") options.operation = Operation::Info;
        } else if (arg == "--output" || arg == "--key-file") {
            auto& path = arg == "--output" ? options.output : options.key;
            if (!path.empty() || ++i >= args.size() || args[i].empty() || args[i].starts_with("--")) {
                throw std::runtime_error("Expected one path for " + arg);
            }
            path = nativePath(args[i]);
        } else if (arg == "--max-password-bytes") {
            if (++i == args.size() || options.limit) throw std::runtime_error("Provide one password limit");
            const auto& value = args[i];
            const auto end = value.data() + value.size();
            auto parsed = std::from_chars(value.data(), end, options.limit);
            if (parsed.ec != std::errc{} || parsed.ptr != end || !options.limit || options.limit > INT_MAX) {
                throw std::runtime_error("Password limit must be a positive byte count up to INT_MAX");
            }
        } else if (arg == "--restore-name") options.restore = true;
        else if (arg == "--generate-key") options.generate = true;
        else if (arg == "--password") options.password = true;
        else if (arg == "--overwrite") options.overwrite = true;
        else throw std::runtime_error("Unknown option: " + arg);
    }
    if (options.restore && (options.operation != Operation::Decrypt || !options.output.empty() || options.overwrite)) {
        throw std::runtime_error("--restore-name requires --decrypt without --output or --overwrite");
    }
    if (options.limit && (!options.password || options.operation == Operation::Info)) {
        throw std::runtime_error("--max-password-bytes requires --password");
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
    if ((options.operation == Operation::Info || options.operation == Operation::Verify)
        && (!options.output.empty() || options.overwrite)) {
        throw std::runtime_error("Inspection and verification do not write output");
    }
    if (options.operation == Operation::Info && (options.password || !options.key.empty())) {
        throw std::runtime_error("Inspection does not use a password");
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

static fs::path parentOf(const fs::path& target) {
    return target.has_parent_path() ? target.parent_path() : fs::path(".");
}

static void requireSpace(const fs::path& target, uintmax_t needed) {
    const auto directory = parentOf(target);
    if (!fs::is_directory(directory)) throw std::runtime_error("Missing output directory: " + utf8(directory));
    const auto available = fs::space(directory).available;
    if (available < needed) {
        throw std::runtime_error("Not enough disk space. Need " + std::to_string(needed)
            + " bytes, available " + std::to_string(available));
    }
}

static void warnScratchFiles(const fs::path& directory) {
    std::error_code ec;
    for (fs::directory_iterator it(directory, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().extension() == ".hedtmp") {
            std::cerr << "Warning: " << utf8(directory)
                      << " contains temporary files. They may be active or contain private data.\n";
            break;
        }
    }
}

static bool safeBasename(const std::string& name) {
    if (name.empty() || name == "." || name == ".." || name.back() == '.' || name.back() == ' ') return false;
    for (unsigned char c : name) {
        if (c < 32 || c == 127 || c == '/' || c == '\\' || c == ':') return false;
    }
    const auto path = nativePath(name);
    return !path.has_root_path() && path == path.filename();
}

static bool suggestName(const fs::path& candidate) {
    std::cout << "Restore original filename " << utf8(candidate.filename()) << "? [y/N]: " << std::flush;
    const int ch = readImmediateKey();
    std::cout << '\n';
    if (ch < 0) throw Cancelled{};
    return ch == 'y' || ch == 'Y';
}

static void summarize(const std::string& operation, uintmax_t size, double derivation,
                      double processing, bool encrypted, const fs::path& target) {
    std::ostringstream report;
    report << std::fixed << std::setprecision(3)
           << "[DONE] " << operation << " successful!\n";
    if (!target.empty()) report << "File saved as: " << utf8(target) << '\n';
    report << "File size: " << humanSize(size) << "\nKey derivation: " << derivation
           << " s\nProcessing time: " << processing << " s\nAverage speed: "
           << (processing > 0 ? size / processing / 1e6 : 0)
           << " MB/s\nAuthentication: " << (encrypted ? "Tag created" : "Verified")
           << "\nTotal active time: " << derivation + processing << " s\n";
    std::cout << report.str() << std::flush;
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
    const bool encrypt = operation == Operation::Encrypt;
    const bool verify = operation == Operation::Verify;
    const bool readOnly = verify || operation == Operation::Info;
    if (readOnly && (!options.output.empty() || options.overwrite)) {
        throw std::runtime_error("Inspection and verification do not write output");
    }
    SecureString name;
    if (encrypt) {
        if (encryptedHint) std::cerr << "Warning: this file may already be encrypted.\n";
        name.value = utf8(filename.filename());
    }
    auto header = encrypt ? format::create(name.value.size()) : format::read(input, size);
    const auto overhead = static_cast<std::streamsize>(header.bytes.size() + header.nameLength + TAG_SIZE);
    const auto payloadSize = encrypt ? size : size - overhead;
    const int version = header.legacy() ? 3 : FILE_VERSION;
    if (operation == Operation::Info) {
        std::cout << "Unverified header | HardEncDec v" << version << "\n"
                  << "AES-256-GCM | PBKDF2-HMAC-SHA256 | " << PBKDF2_ITERATIONS << " iterations\n"
                  << "File size: " << size << " bytes\nPayload: " << payloadSize
                  << " bytes\nEncrypted filename: " << header.nameLength << " bytes\n"
                  << "Use --verify to authenticate the file.\n";
        return true;
    }
    const std::string label = encrypt ? "Encryption" : verify ? "Verification" : "Decryption";
    std::cout << label << " (v" << version << ")\n";
    auto& target = options.output;
    bool offerName = isInteractive() && operation == Operation::Decrypt && target.empty()
        && !options.overwrite && header.nameLength && !options.restore;
    if (options.restore && !header.nameLength) throw std::runtime_error("V3 has no original filename");
    std::optional<FileState> expected, keyState;
    const uintmax_t needed = static_cast<uintmax_t>(payloadSize) + (encrypt ? overhead : 0);
    if (!verify) {
        if (target.empty()) {
            options.output = getOutputFilename(filename, operation);
            if (isInteractive() && options.operation == Operation::Ask && !options.restore) {
                auto path = getInput("Output path [Enter for " + utf8(target) + "]: ");
                if (inputClosed()) return false;
                if (!path.empty()) { options.output = nativePath(path); offerName = false; }
            }
        }
        if (!options.restore) std::cout << "Output: " << utf8(target) << std::endl;
        if (!options.restore) expected = inspectFile(target);
        if (expected && fs::equivalent(filename, target)) {
            throw std::runtime_error("Destination refers to the input file");
        }
        if (expected && !options.overwrite) {
            if (!isInteractive() && (options.password || !options.key.empty())) {
                throw std::runtime_error("Output exists. Choose another --output path or use --overwrite");
            }
            if (!askOverwrite()) return false;
        }
        requireSpace(target, needed);
        warnScratchFiles(parentOf(target));
    }

    if (!chooseCredentials(options)) return false;
    SecureString password;
    if (options.password) {
        if (isInteractive()) std::cout << "Ctrl+R toggles password visibility. Esc cancels.\n";
        if (!getPassword(label, password, encrypt, options.limit)) return false;
    } else {
        std::cout << "Key file: " << utf8(fs::absolute(options.key)) << std::endl;
        keyState = inspectFile(options.key, true);
        if (!keyState) throw std::runtime_error("Key file not found: " + utf8(options.key));
        if (encrypt && fs::equivalent(options.key, filename)) {
            throw std::runtime_error("Cannot encrypt the active key file");
        }
        if (expected && fs::equivalent(options.key, target)) {
            throw std::runtime_error("Destination refers to the active key file");
        }
        readKey(options.key, password.value);
    }

    auto checkFiles = [&]() {
        checkCancelled();
        if (inspectFile(filename, true) != initial) throw std::runtime_error("Input changed during operation");
        if (keyState && inspectFile(options.key, true) != keyState) {
            throw std::runtime_error("Key file changed during operation");
        }
        if (!verify && !options.restore && inspectFile(target) != expected) {
            throw std::runtime_error("Destination changed during operation");
        }
    };
    InterruptGuard guard;
    checkFiles();
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    Cipher cipher(header, password, encrypt);
    const auto derived = Clock::now();
    password.clear();
    checkFiles();
    std::optional<AtomicOutput> output;
    if (!verify) {
        requireSpace(target, needed);
        output.emplace(target, expected);
    }
    cipher.process(input, payloadSize, output ? &*output : nullptr, name, label);
    if (input.peek() != EOF || !input.eof() || input.bad()) {
        throw std::runtime_error("Input changed or could not be read completely");
    }
    checkFiles();
    const auto promptStart = Clock::now();
    if (options.restore || offerName) {
        if (!safeBasename(name.value)) {
            if (options.restore) throw std::runtime_error("Unsafe original name. Use --output instead");
        } else {
            const auto candidate = filename.parent_path() / nativePath(name.value);
            if (options.restore || (target != candidate && suggestName(candidate))) {
                if (inspectFile(candidate)) {
                    throw std::runtime_error("Original name already exists. Choose a different --output path");
                }
                output->selectSibling(candidate, std::nullopt);
                target = candidate;
                expected.reset();
            }
        }
    }
    const auto promptTime = Clock::now() - promptStart;
    checkFiles();
    if (output) output->commit();
    const double processing = std::chrono::duration<double>(Clock::now() - derived - promptTime).count();
    if (!encrypt && !name.value.empty()) {
        for (auto& c : name.value) if (static_cast<unsigned char>(c) < 32 || c == 127) c = '?';
        std::cout << "Original filename: " << name.value << '\n';
    }
    summarize(label, payloadSize, std::chrono::duration<double>(derived - start).count(),
              processing, encrypt, target);
    return true;
}

static void generateKey(const fs::path& filename) {
    SecureString key;
    generateRandomPassword(key.value, 64);
    saveKey(key.value, filename);
    std::cout << "Key saved to " << utf8(fs::absolute(filename)) << "\nStore this file securely!\n";
}

static int guarded(auto task) {
    try {
        return task();
    } catch (const Cancelled&) {
        std::cerr << "Cancelled.\n";
        return 2;
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << std::endl;
        return 1;
    }
}

static int run(const std::vector<std::string>& args) {
    if (args.size() == 1 && args[0] == "--version") {
        std::cout << "HardEncDec " << APP_VERSION << std::endl;
        return 0;
    }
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
        const int result = guarded([&]() {
            if (option == 1) {
                const auto name = getInput("New key path [Enter for password.key]: ");
                if (inputClosed()) return 2;
                generateKey(name.empty() ? fs::path("password.key") : nativePath(name));
            } else {
                Options options;
                options.input = nativePath(getInput("Enter file path: "));
                if (options.input.empty() || !processFile(options)) return 2;
            }
            return 0;
        });
        status = result;
        if (result == 2) continue;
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
    const int result = guarded([&]() {
        std::vector<std::string> args;
        for (int i = 1; i < argc; ++i) args.push_back(utf8(fs::path(argv[i])));
        return run(args);
    });
    if (result == 1 && argc == 2 && argv[1][0] != '-') pauseForKey();
    return result;
}
