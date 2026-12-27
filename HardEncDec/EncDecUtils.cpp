#include <algorithm>
#include <cctype>
#include <cstring>
#include <optional>
#include <sstream>
#include <string_view>
#include <vector>
#include <filesystem>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cwchar>
#include <poll.h>
#include <sys/ioctl.h>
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

void generateRandomPassword(std::string& password, size_t length) {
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

    password.clear();
    password.reserve(length);

    while (password.size() < length) {
        unsigned char buf[64];
        size_t want = std::min(sizeof(buf), length - password.size());
        if (RAND_bytes(buf, static_cast<int>(want)) != 1) {
            OPENSSL_cleanse(buf, sizeof(buf));
            throw std::runtime_error("Random number generation failed");
        }
        for (size_t i = 0; i < want; ++i) {
            // 256 is not a multiple of the set size, so taking a plain modulo would
            // make the first characters measurably more likely than the rest.
            if (buf[i] >= allowedChars.size()) continue;
            password.push_back(allowedChars[buf[i]]);
        }
        OPENSSL_cleanse(buf, sizeof(buf));
    }
}

void saveKey(const std::string& key, const fs::path& filename) {
    if (inspectFile(filename)) throw std::runtime_error("Key already exists: " + utf8(filename));
    AtomicOutput out(filename, std::nullopt);
    out.write(key.data(), key.size());
    out.commit();
}

void readKey(const fs::path& filename, std::string& key) {
    std::ifstream in(filename, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Cannot open file for reading: " + utf8(filename));
    }

    key.reserve(256);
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

}


Operation chooseOperation(bool looksEncrypted) {
    if (looksEncrypted) {
        std::cout << style::cyan("This file resembles a HardEncDec encrypted file.") << '\n';
    }
    for (;;) {
        std::cout << "Encrypt, decrypt, verify (v), info (i) or cancel? "
                  << style::bold(looksEncrypted ? "[e/D/c]" : "[E/d/c]") << ": " << std::flush;
        int ch = readImmediateKey();
        std::cout << '\n';
        switch (ch) {
        case '\r': return looksEncrypted ? Operation::Decrypt : Operation::Encrypt;
        case 'e': case 'E': return Operation::Encrypt;
        case 'd': case 'D': return Operation::Decrypt;
        case 'v': case 'V': return Operation::Verify;
        case 'i': case 'I': return Operation::Info;
        case 'c': case 'C': case -1: return Operation::Cancel;
        default: std::cout << style::yellow("Choose e, d, v, i, c or press Enter for the default.") << '\n';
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

namespace {
// Keep navigation events distinct from both UTF-8 bytes and EOF.
enum Key { Ignore = 256, Left, Right, Home, End, Backspace, Delete, WordLeft, WordRight };

#ifndef _WIN32
int escapeByte() {
    pollfd fd{STDIN_FILENO, POLLIN, 0};
    unsigned char byte;
    return ::poll(&fd, 1, 100) > 0 && ::read(STDIN_FILENO, &byte, 1) == 1 ? byte : EOF;
}

// Consume the entire CSI or SS3 sequence. A trailing 'D' must never be
// mistaken for a menu choice, and an isolated Escape must not block input.
int escapeKey() {
    int prefix = escapeByte();
    if (prefix == EOF) return 27;
    if (prefix == 3 || prefix == 4 || prefix == '\n' || prefix == '\r') return prefix;
    if (prefix != '[' && prefix != 'O') return Ignore;
    std::string args;
    for (;;) {
        int ch = escapeByte();
        if (ch < 0) return Ignore;
        if (ch == 3 || ch == 4) return ch;
        if (ch >= 0x20 && ch <= 0x3f) {
            if (args.size() < 16) args += static_cast<char>(ch);
            continue;
        }
        const bool ctrl = args == "1;5" || args == "5";
        switch (ch) {
        case 'D': return ctrl ? WordLeft : Left;
        case 'C': return ctrl ? WordRight : Right;
        case 'H': return Home;
        case 'F': return End;
        case '~':
            if (args == "1" || args == "7") return Home;
            if (args == "4" || args == "8") return End;
            if (args == "3") return Delete;
            return Ignore;
        default: return Ignore;
        }
    }
}
#endif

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
        return windowsKey();
#else
        unsigned char ch;
        if (::read(STDIN_FILENO, &ch, 1) != 1) return EOF;
        return ch == 27 ? escapeKey() : ch;
#endif
    }

private:
    bool interactive = isInteractive();
#ifdef _WIN32
    KEY_EVENT_RECORD key{};
    wchar_t high{};
    // Read key events so navigation also works in consoles that don't
    // translate arrow keys into VT escape sequences.
    int windowsKey() {
        if (pos < count) return static_cast<unsigned char>(bytes[pos++]);
        for (;;) {
            if (!key.wRepeatCount) {
                INPUT_RECORD record;
                DWORD n;
                if (!ReadConsoleInputW(handle, &record, 1, &n) || !n) return EOF;
                if (record.EventType != KEY_EVENT || !record.Event.KeyEvent.bKeyDown) continue;
                key = record.Event.KeyEvent;
                if (!key.wRepeatCount) continue;
            }
            --key.wRepeatCount;
            const bool ctrl = (key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
            switch (key.wVirtualKeyCode) {
            case VK_LEFT: return ctrl ? WordLeft : Left;
            case VK_RIGHT: return ctrl ? WordRight : Right;
            case VK_HOME: return Home;
            case VK_END: return End;
            case VK_DELETE: return Delete;
            case VK_UP: case VK_DOWN: return Ignore;
            case VK_ESCAPE: return 27;
            }
            wchar_t ch = key.uChar.UnicodeChar;
            if (!ch) continue;
            if (ch >= 0xd800 && ch <= 0xdbff) {
                high = ch;
                continue;
            }
            wchar_t units[] = {high, ch};
            int length = high ? 2 : 1;
            high = 0;
            count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, units + 2 - length,
                length, bytes, sizeof(bytes), nullptr, nullptr);
            if (!count) throw std::runtime_error("Invalid Unicode input");
            pos = 1;
            return static_cast<unsigned char>(bytes[0]);
        }
    }
    HANDLE handle = GetStdHandle(STD_INPUT_HANDLE);
    DWORD saved{};
    char bytes[4]{};
    int pos = 0, count = 0;
#else
    termios saved{};
#endif
};

size_t previousChar(const std::string& text, size_t at) {
    if (at) --at;
    while (at && (text[at] & 0xc0) == 0x80) --at;
    return at;
}

size_t nextChar(const std::string& text, size_t at) {
    if (at < text.size()) ++at;
    while (at < text.size() && (text[at] & 0xc0) == 0x80) ++at;
    return at;
}

bool separator(char c) {
    return c == ' ' || c == '/' || c == '\\';
}

void eraseRange(std::string& text, size_t first, size_t last) {
    const size_t length = last - first;
    if (!length) return;
    // Wipe the stale bytes left at the end after shifting a password.
    std::memmove(text.data() + first, text.data() + last, text.size() - last);
    OPENSSL_cleanse(text.data() + text.size() - length, length);
    text.resize(text.size() - length);
}

struct TerminalSize {
    size_t columns = 80, rows = 24;
};

TerminalSize terminalSize() {
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO info;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info)) {
        return {static_cast<size_t>(info.srWindow.Right - info.srWindow.Left + 1),
                static_cast<size_t>(info.srWindow.Bottom - info.srWindow.Top + 1)};
    }
#else
    winsize size{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col && size.ws_row) {
        return {size.ws_col, size.ws_row};
    }
#endif
    return {};
}

size_t cellWidth(std::string_view glyph) {
    if (glyph.size() == 1) return 1;
#ifndef _WIN32
    std::mbstate_t state{};
    wchar_t wc;
    if (std::mbrtowc(&wc, glyph.data(), glyph.size(), &state) == glyph.size()) {
        const int cells = ::wcwidth(wc);
        if (cells >= 0) return static_cast<size_t>(cells);
    }
#endif
    // Reserve room for a wide character if the terminal width is unknown.
    return 2;
}

void moveUp(size_t rows) {
    if (rows) std::cout << "\033[" << rows << 'A';
}

// Wrap explicitly, leaving the rightmost column for the insertion cursor.
// This avoids depending on whether the terminal wraps at the last column
// immediately or only after receiving the next character.
class LineDisplay {
public:
    LineDisplay(const std::string& prompt, bool password) : password(password) {
        if (prompt.size() + 12 > size.columns) std::cout << prompt << '\n';
        else label = prompt;
        std::cout << label << std::flush;
        // The suggested output path in a prompt may itself contain Unicode.
        for (size_t i = 0; i < label.size();) {
            const size_t next = nextChar(label, i);
            column += cellWidth(std::string_view(label).substr(i, next - i));
            i = next;
        }
    }

    ~LineDisplay() {
        // Invalid input or a console error can interrupt a reveal before Enter.
        if (revealed) {
            clearRows();
            std::cout.flush();
        }
    }

    void toggleVisibility(const std::string& text, size_t cursor) {
        if (!ansi) return;
        revealed = !revealed;
        draw(text, cursor, 0);
    }

    void finish(const std::string& text, size_t cursor) {
        if (!revealed && cursor == text.size()) return;
        revealed = false;
        draw(text, text.size(), 0);
    }

    void draw(const std::string& text, size_t cursor, size_t appended) {
        // A plain terminal cannot erase a revealed password. Keep it hidden
        // and show path corrections on a new line instead of moving the cursor.
        if (!ansi) {
            if (password) return;
            if (appended) std::cout << std::string_view(text).substr(cursor - appended, appended);
            else std::cout << '\n' << label << text;
            std::cout.flush();
            return;
        }
        const bool masked = password && !revealed;
        if (appended) {
            const auto glyph = masked ? std::string_view("*") :
                std::string_view(text).substr(cursor - appended, appended);
            const size_t cells = cellWidth(glyph);
            if (column && column + cells >= size.columns) {
                std::cout << "\r\n";
                column = 0;
                if (row + 1 < size.rows) ++row;
            }
            column += cells;
            std::cout << glyph << std::flush;
            return;
        }

        // Only copy password bytes into the display buffer during a reveal.
        std::string line = label;
        size_t caret = label.size();
        if (masked) {
            for (size_t i = 0; i < text.size(); i = nextChar(text, i)) {
                line += '*';
                if (i < cursor) ++caret;
            }
        } else {
            line += text;
            caret += cursor;
        }

        std::vector<size_t> starts{0};
        column = 0;
        for (size_t i = 0; i < line.size();) {
            const size_t next = nextChar(line, i);
            const size_t cells = cellWidth(std::string_view(line).substr(i, next - i));
            if (column && column + cells >= size.columns) {
                starts.push_back(i);
                column = 0;
            }
            column += cells;
            i = next;
        }
        const size_t caretRow = std::upper_bound(starts.begin(), starts.end(), caret) - starts.begin() - 1;
        // Only scroll when the input is taller than the entire terminal.
        const size_t first = starts.size() > size.rows ? std::min(caretRow, starts.size() - size.rows) : 0;
        const size_t last = std::min(starts.size(), first + size.rows);
        starts.push_back(line.size());

        clearRows();
        for (size_t i = first; i < last; ++i) {
            if (i != first) std::cout << "\r\n";
            std::cout.write(line.data() + starts[i], starts[i + 1] - starts[i]);
        }
        row = caretRow - first;
        if (caret < line.size()) {
            // Reprint the prefix so the terminal positions the cursor using
            // its own glyph widths, including combining marks.
            std::cout << '\r';
            moveUp(last - 1 - caretRow);
            std::cout.write(line.data() + starts[caretRow], caret - starts[caretRow]);
        }
        std::cout.flush();
        OPENSSL_cleanse(line.data(), line.size());
    }

private:
    void clearRows() const {
        std::cout << '\r';
        moveUp(row);
        std::cout << "\033[2K\033[J";
    }

    const TerminalSize size = terminalSize();
    const bool ansi = supportsAnsi();
    const bool password;
    bool revealed = false;
    std::string label;
    size_t row = 0, column = 0;
};
// Completion applies only to paths, never to a password. Expand a unique
// prefix or cycle through matches on repeated Tab presses.
class PathCompletion {
    std::vector<std::string> matches;
    size_t index = 0;
public:
    void reset() { matches.clear(); index = 0; }

    void complete(std::string& text, size_t& cursor) {
        if (matches.empty()) {
            const bool quoted = !text.empty() && (text.front() == '"' || text.front() == '\'');
            if (quoted && !cursor) return;
            const size_t last = cursor - (quoted && cursor > 1 && text[cursor - 1] == text.front());
            const auto typed = nativePath(text.substr(quoted, last - quoted));
            const auto directory = typed.has_parent_path() ? typed.parent_path() : fs::path(".");
            const auto prefix = utf8(typed.filename());
            const auto base = text.substr(0, last - prefix.size());
            auto suffix = text.substr(last);
            if (quoted && (text.size() == 1 || text.back() != text.front())) suffix += text.front();
            std::error_code error;
            for (fs::directory_iterator it(directory, error), end; !error && it != end; it.increment(error)) {
                std::string item = utf8(it->path().filename());
                if (!item.starts_with(prefix) || (prefix.empty() && item.starts_with('.'))) continue;
                if (std::any_of(item.begin(), item.end(), [](unsigned char c) { return c < 32 || c == 127; })) continue;
                std::error_code typeError;
                if (it->is_directory(typeError)) item += static_cast<char>(fs::path::preferred_separator);
                matches.push_back(base + item + suffix);
            }
            std::sort(matches.begin(), matches.end());
            tail = suffix.size();
        }
        if (matches.empty()) {
            if (supportsAnsi()) std::cout << '\a' << std::flush;
            return;
        }
        text = matches[index];
        cursor = text.size() - tail;
        index = (index + 1) % matches.size();
    }
private:
    size_t tail = 0;
};
} // namespace

static bool g_inputClosed = false;

bool inputClosed() {
    return g_inputClosed;
}

int readImmediateKey() {
    flushOutput();
    ConsoleInput input;
    int ch;
    do { ch = input.next(); } while (ch >= Ignore);
    if (ch == 27) return -1;
    if (ch == EOF || ch == 3 || ch == 4) {
        g_inputClosed = true;
        return -1;
    }
    return ch == '\n' ? '\r' : ch;
}

bool readInputLine(std::string& out, const std::string& prompt, bool masked, size_t limit) {
    out.clear();
    if (masked) out.reserve(256);
    ConsoleInput input;
    const bool interactive = isInteractive();
    // A terminal can feed a pipe or log. Keep editing the input, but never
    // echo keystrokes or a revealed password into redirected output.
    std::optional<LineDisplay> display;
    if (interactive && isOutputInteractive()) display.emplace(prompt, masked);
    else std::cout << prompt;
    flushOutput();
    PathCompletion completion;
    size_t cursor = 0;
    for (;;) {
        int ch = input.next();
        const bool cancelled = ch == EOF || ch == 3 || ch == 4;
        const bool escape = interactive && ch == 27;
        if (cancelled || escape || ch == '\r' || ch == '\n') {
            if (display) display->finish(out, cursor);
            std::cout << std::endl;
            if (cancelled) g_inputClosed = true;
            return !cancelled && !escape;
        }
        if (interactive) {
            if (ch == '\t' && !masked) {
                completion.complete(out, cursor);
                if (display) display->draw(out, cursor, 0);
                continue;
            }
            completion.reset();
            if (masked && ch == 18) { // Ctrl+R toggles visibility for this prompt.
                if (display) display->toggleVisibility(out, cursor);
                continue;
            }
            switch (ch) {
            case 1: ch = Home; break;   // Ctrl+A
            case 2: ch = Left; break;   // Ctrl+B
            case 5: ch = End; break;    // Ctrl+E
            case 6: ch = Right; break;  // Ctrl+F
            case 8: case 127: ch = Backspace; break;
            }
        }
        size_t appended = 0;
        switch (ch) {
        case Ignore: continue;
        case Left: cursor = previousChar(out, cursor); break;
        case Right: cursor = nextChar(out, cursor); break;
        case Home: cursor = 0; break;
        case End: cursor = out.size(); break;
        case WordLeft:
            while (cursor && separator(out[cursor - 1])) --cursor;
            while (cursor && !separator(out[cursor - 1])) cursor = previousChar(out, cursor);
            break;
        case WordRight:
            while (cursor < out.size() && !separator(out[cursor])) cursor = nextChar(out, cursor);
            while (cursor < out.size() && separator(out[cursor])) ++cursor;
            break;
        case Delete:
            eraseRange(out, cursor, nextChar(out, cursor));
            break;
        case Backspace: {
            const auto before = previousChar(out, cursor);
            eraseRange(out, before, cursor);
            cursor = before;
            break;
        }
        default: {
            // Validate a complete UTF-8 scalar before inserting it at the cursor.
            if (ch < 32 || (ch >= 127 && ch < 194) || ch > 244) {
                g_inputClosed = true;
                throw std::runtime_error("Unsupported control character or invalid UTF-8 input");
            }
            const int length = ch < 128 ? 1 : ch < 224 ? 2 : ch < 240 ? 3 : 4;
            char bytes[4] = {static_cast<char>(ch)};
            for (int i = 1; i < length; ++i) {
                int c = input.next();
                if (c < 128 || c > 191 || (i == 1 && ((ch == 224 && c < 160) ||
                    (ch == 237 && c >= 160) || (ch == 240 && c < 144) || (ch == 244 && c >= 144)))) {
                    g_inputClosed = true;
                    throw std::runtime_error("Invalid UTF-8 input");
                }
                bytes[i] = static_cast<char>(c);
            }
            if (masked && limit && out.size() + length > limit) {
                OPENSSL_cleanse(bytes, sizeof(bytes));
                g_inputClosed = true;
                throw std::runtime_error("Password exceeds the configured " + std::to_string(limit) + " byte limit");
            }
            if (cursor == out.size()) appended = length;
            out.insert(cursor, bytes, length);
            cursor += length;
            OPENSSL_cleanse(bytes, sizeof(bytes));
        }
        }
        if (display) display->draw(out, cursor, appended);
    }
}

std::string getInput(const std::string& prompt) {
    std::string input;
    if (!readInputLine(input, prompt, false)) throw Cancelled{};
    if (input.size() >= 2 && (input.front() == '"' || input.front() == '\'') && input.back() == input.front()) {
        return input.substr(1, input.size() - 2);
    }
    return input;
}

bool askOverwrite() {
    // One keypress, matching the menu. Only free text needs Enter.
    while (true) {
        std::cout << style::yellow("=> Output file exists. Overwrite?") << " " << style::bold("(y/n)") << ": " << std::flush;
        int ch = readImmediateKey();
        if (ch < 0) return false;
        char c = static_cast<char>(ch);
        if (c == 'y' || c == 'Y' || c == 'n' || c == 'N') {
            std::cout << c << std::endl;
            return (c == 'y' || c == 'Y');
        }
        std::cout << "\n" << style::yellow("Invalid choice. Press y or n.") << std::endl;
    }
}

// A filename limit counts bytes on Linux and UTF-16 code units on Windows.
size_t filenameLimit(const fs::path& path) {
    const auto directory = path.has_parent_path() ? path.parent_path() : fs::path(".");
#ifdef _WIN32
    auto absolute = fs::absolute(directory).native();
    DWORD units = 0;
    if (!GetVolumeInformationW(fs::absolute(directory).root_path().c_str(), nullptr, 0,
                               nullptr, &units, nullptr, nullptr, 0) || !units) units = 255;
    if (absolute.starts_with(L"\\\\?\\")) return units;
    // Also support executables using the traditional Win32 full path limit.
    if (!absolute.ends_with(L'\\')) absolute += L'\\';
    if (absolute.size() >= MAX_PATH - 1) throw std::runtime_error("Output folder path is too long");
    return std::min<size_t>(units, MAX_PATH - 1 - absolute.size());
#else
    const long limit = ::pathconf(directory.c_str(), _PC_NAME_MAX);
    return limit > 0 ? static_cast<size_t>(limit) : 255;
#endif
}

// Reserve space for the extension and number before cutting the stem. For
// an unusually long extension, treat it as part of the text to shorten.
static fs::path fittedName(const fs::path& path, size_t limit, unsigned number) {
    auto stem = path.stem().native();
    auto extension = path.extension().native();
    const auto suffix = number ? fs::path(" (" + std::to_string(number) + ")").native()
                               : fs::path::string_type{};
    if (limit <= suffix.size()) throw std::runtime_error("Output name has no room for a number");
    if (extension.size() + suffix.size() >= limit) {
        stem += extension;
        extension.clear();
    }
    const size_t room = limit - extension.size() - suffix.size();
    if (stem.size() > room) {
        size_t end = room;
#ifdef _WIN32
        if (end && stem[end - 1] >= 0xd800 && stem[end - 1] <= 0xdbff) --end;
#else
        while (end && (stem[end] & 0xc0) == 0x80) --end;
#endif
        stem.resize(end);
        if (stem.empty()) stem = fs::path("_").native();
    }
    return path.parent_path() / (stem + suffix + extension);
}

fs::path availablePath(const fs::path& path) {
    const auto limit = filenameLimit(path);
    for (unsigned n = 0; n <= 100000; ++n) {
        const auto candidate = fittedName(path, limit, n);
        if (fs::symlink_status(candidate).type() == fs::file_type::not_found) return candidate;
    }
    throw std::runtime_error("Cannot find an unused filename");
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

std::string humanSize(uintmax_t bytes) {
    const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"};
    size_t index = 0;
    double value = static_cast<double>(bytes);
    while (value >= 1024 && index + 1 < std::size(units)) {
        value /= 1024;
        ++index;
    }
    std::ostringstream out;
    out << std::fixed << std::setprecision(index ? 2 : 0) << value << ' ' << units[index];
    return out.str();
}

void flushOutput() {
    if (!std::cout.flush()) throw std::runtime_error("Cannot write to standard output");
}

Progress::~Progress() {
    if (interactive && activeLine && std::cout.good()) {
        std::cout << '\n';
        std::cout.flush();
    }
}

void Progress::update(std::streamsize current, std::streamsize total, const std::string& operation) {
    const auto now = Clock::now();
    if (current != total && (!interactive || now - last < std::chrono::milliseconds(150))) return;
    last = now;
    const double seconds = std::chrono::duration<double>(now - start).count();
    const double rate = seconds > 0 ? current / seconds : 0;
    const double fraction = total ? std::clamp(static_cast<double>(current) / total, 0.0, 1.0) : 1.0;
    const bool complete = current == total;
    const int percent = complete ? 100 : std::min(99, static_cast<int>(fraction * 100));
    const std::string sizes = humanSize(current) + " / " + humanSize(total);
    std::ostringstream speed;
    speed << std::fixed << std::setprecision(1) << rate / 1e6 << " MB/s";
    if (!interactive) {
        std::cout << operation << " " << percent << "% | " << sizes << " | " << speed.str() << '\n';
        flushOutput();
        return;
    }

    const size_t width = style::lineWidth();
    std::string stats = std::to_string(percent) + "%";
    std::cout << style::clearLine;
    if (width < stats.size()) {
        std::cout << (complete ? '+' : '.');
    } else if (width < operation.size() + 2 + 4) {
        std::cout << stats;
    } else {
        // Budget the plain ASCII fields before adding colors or the bar.
        const size_t available = width - operation.size() - 2;
        stats.insert(0, 4 - stats.size(), ' ');
        auto append = [&](const std::string& field) {
            if (stats.size() + 2 + field.size() <= available) stats += "  " + field;
        };
        append(sizes);
        append(speed.str());
        if (rate && !complete) append("ETA " + formatDuration((total - current) / rate));

        std::cout << style::bold(operation) << "  ";
        const size_t remaining = available - stats.size();
        // Two brackets and two spaces surround the bar.
        if (remaining >= 14) {
            const size_t barWidth = std::min<size_t>(28, remaining - 4);
            std::cout << style::progressBar(fraction, barWidth, complete) << "  ";
        }
        std::cout << stats;
    }
    activeLine = !complete;
    if (complete) std::cout << '\n';
    flushOutput();
}
