#include "CliStyle.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <optional>
#include <sstream>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/ioctl.h>
#include <unistd.h>
#endif

namespace {

std::optional<std::string> envVar(const char* name) {
#ifdef _WIN32
    char buf[256];
    DWORD len = GetEnvironmentVariableA(name, buf, static_cast<DWORD>(sizeof(buf)));
    if (len == 0) {
        if (GetLastError() == ERROR_ENVVAR_NOT_FOUND) return std::nullopt;
        return std::string{};
    }
    if (len < sizeof(buf)) return std::string(buf, len);
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::string value(len, '\0');
        const DWORD written = GetEnvironmentVariableA(name, value.data(), len);
        if (written == 0) {
            if (GetLastError() == ERROR_ENVVAR_NOT_FOUND) return std::nullopt;
            return std::string{};
        }
        if (written < len) {
            value.resize(written);
            return value;
        }
        len = written;
    }
    return std::nullopt;
#else
    const char* value = std::getenv(name);
    if (!value) return std::nullopt;
    return std::string(value);
#endif
}

bool containsUtf8(std::string_view value) {
    std::string lower;
    lower.reserve(value.size());
    for (unsigned char c : value) {
        lower.push_back(static_cast<char>(std::tolower(c)));
    }
    return lower.find("utf-8") != std::string::npos ||
           lower.find("utf8") != std::string::npos;
}

std::string wrapAnsi(std::string_view code, std::string_view text, bool errorStream) {
    if (text.empty() || !supportsColor(errorStream)) return std::string(text);
    std::string out;
    out.reserve(code.size() + text.size() + 7);
    out.append("\033[").append(code).push_back('m');
    out.append(text).append("\033[0m");
    return out;
}

std::string repeatGlyph(std::string_view glyph, size_t count) {
    std::string out;
    out.reserve(glyph.size() * count);
    for (size_t i = 0; i < count; ++i) {
        out.append(glyph);
    }
    return out;
}

} // namespace

bool isOutputInteractive() {
#ifdef _WIN32
    DWORD mode;
    return GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode) != 0;
#else
    return isatty(STDOUT_FILENO) != 0;
#endif
}

bool isErrorInteractive() {
#ifdef _WIN32
    DWORD mode;
    return GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &mode) != 0;
#else
    return isatty(STDERR_FILENO) != 0;
#endif
}

bool supportsAnsi(bool errorStream) {
#ifdef _WIN32
    DWORD mode{};
    const HANDLE handle = GetStdHandle(errorStream ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
    constexpr DWORD required = ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    if (!GetConsoleMode(handle, &mode) || (mode & required) != required) return false;
#else
    if (errorStream ? !isErrorInteractive() : !isOutputInteractive()) return false;
#endif
    const auto term = envVar("TERM");
    return !term || *term != "dumb";
}

bool supportsColor(bool errorStream) {
    if (!supportsAnsi(errorStream)) return false;
    const auto noColor = envVar("NO_COLOR");
    return !noColor || noColor->empty();
}

bool supportsUnicode() {
    if (!isOutputInteractive()) return false;
#ifdef _WIN32
    return GetConsoleOutputCP() == CP_UTF8;
#else
    for (const char* name : {"LC_ALL", "LC_CTYPE", "LANG"}) {
        if (const auto value = envVar(name); value && !value->empty()) {
            return containsUtf8(*value);
        }
    }
    return false;
#endif
}

size_t terminalWidth() {
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO info;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info) &&
        info.srWindow.Right >= info.srWindow.Left) {
        return static_cast<size_t>(info.srWindow.Right - info.srWindow.Left + 1);
    }
#else
    winsize size{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col) {
        return static_cast<size_t>(size.ws_col);
    }
#endif
    return 80;
}

std::string formatDuration(double seconds) {
    if (!std::isfinite(seconds) || seconds < 0.0) return "--";
    constexpr double maxSeconds = 99.0 * 3600.0 + 59.0 * 60.0 + 59.0;
    if (seconds > maxSeconds) return ">99h";
    const auto total = static_cast<long long>(std::llround(seconds));
    std::ostringstream out;
    if (total < 60) {
        out << total << 's';
    } else if (total < 3600) {
        out << (total / 60) << ':' << std::setw(2) << std::setfill('0') << (total % 60);
    } else {
        out << (total / 3600) << ':'
            << std::setw(2) << std::setfill('0') << ((total % 3600) / 60) << ':'
            << std::setw(2) << std::setfill('0') << (total % 60);
    }
    return out.str();
}

namespace style {

std::string bold(std::string_view text, bool errorStream) {
    return wrapAnsi("1", text, errorStream);
}

std::string dim(std::string_view text, bool errorStream) {
    return wrapAnsi("2", text, errorStream);
}

std::string red(std::string_view text, bool errorStream) {
    return wrapAnsi("1;31", text, errorStream);
}

std::string green(std::string_view text, bool errorStream) {
    return wrapAnsi("1;32", text, errorStream);
}

std::string yellow(std::string_view text, bool errorStream) {
    return wrapAnsi("33", text, errorStream);
}

std::string cyan(std::string_view text, bool errorStream) {
    return wrapAnsi("36", text, errorStream);
}

std::string boldCyan(std::string_view text, bool errorStream) {
    return wrapAnsi("1;36", text, errorStream);
}

size_t lineWidth() {
    // Leave the last column free on terminals that wrap immediately.
    const size_t cols = terminalWidth();
    return cols > 1 ? cols - 1 : 1;
}

std::string rule(size_t width) {
    const size_t count = std::min(width, lineWidth());
    const std::string_view glyph = supportsUnicode() ? "\xe2\x94\x80" : "-"; // ─
    return dim(repeatGlyph(glyph, count));
}

std::string banner(std::string_view title, std::string_view subtitle) {
    std::string out;
    const size_t width = lineWidth();
    // Inner width: "  " + title + "  ·  " + subtitle + "  "
    const size_t innerWidth = 2 + title.size() + 5 + subtitle.size() + 2;
    const bool fitsBox = width >= innerWidth + 2;
    if (supportsUnicode() && supportsColor() && fitsBox) {
        const std::string bar = repeatGlyph("\xe2\x94\x80", innerWidth); // ─
        out.append(cyan("\xe2\x95\xad" + bar + "\xe2\x95\xae")).push_back('\n');
        out.append(cyan("\xe2\x94\x82"))
           .append("  ")
           .append(bold(title))
           .append(dim("  \xc2\xb7  " + std::string(subtitle)))
           .append("  ")
           .append(cyan("\xe2\x94\x82"))
           .push_back('\n');
        out.append(cyan("\xe2\x95\xb0" + bar + "\xe2\x95\xaf")).append("\n\n");
    } else {
        // Both labels are ASCII. Drop the version before cutting the name.
        if (title.size() > width) title = title.substr(0, title.find(' '));
        out.append(title.substr(0, width));
        if (title.size() + 3 + subtitle.size() <= width) out.append(" | ").append(subtitle);
        else if (subtitle.size() <= width) out.append("\n").append(subtitle);
        out.push_back('\n');
        out.append(std::min<size_t>(43, width), '=').append("\n\n");
    }
    return out;
}

std::string section(std::string_view title, size_t width) {
    if (!isOutputInteractive()) return {};
    return "\n" + boldCyan(title) + "\n" + rule(width) + "\n";
}

std::string field(std::string_view label, std::string_view value, int width) {
    std::ostringstream out;
    out << "  " << std::left << std::setw(width) << label << value << '\n';
    return out.str();
}

std::string spinnerFrame(size_t index) {
    static constexpr const char* utf8Frames[] = {
        "\xe2\xa0\x8b", "\xe2\xa0\x99", "\xe2\xa0\xb9", "\xe2\xa0\xb8", "\xe2\xa0\xbc",
        "\xe2\xa0\xb4", "\xe2\xa0\xa6", "\xe2\xa0\xa7", "\xe2\xa0\x87", "\xe2\xa0\x8f"
    };
    static constexpr const char* asciiFrames[] = {"|", "/", "-", "\\"};
    const bool unicode = supportsUnicode();
    const char* const* frames = unicode ? utf8Frames : asciiFrames;
    const size_t count = unicode ? 10 : 4;
    return cyan(frames[index % count]);
}

std::string derivationLine(size_t frame, double elapsed) {
    const size_t width = lineWidth();
    const std::string duration = formatDuration(elapsed);
    constexpr std::string_view label = " Deriving key...";
    std::string line = spinnerFrame(frame);
    // The frame occupies one cell, regardless of ANSI styling or UTF-8 bytes.
    if (1 + label.size() <= width) {
        line.append(label);
        if (2 + label.size() + duration.size() <= width) line += " " + dim(duration);
    } else if (2 + duration.size() <= width) {
        line += " " + dim(duration);
    }
    return line;
}

std::string progressBar(double fraction, size_t width, bool complete) {
    if (!width) return {};
    const double clamped = std::clamp(fraction, 0.0, 1.0);
    size_t filled = static_cast<size_t>(std::llround(clamped * static_cast<double>(width)));
    if (!complete && filled == width) --filled;
    const bool unicode = supportsUnicode();
    const std::string_view fullGlyph = unicode ? "\xe2\x96\x88" : "#";   // █
    const std::string_view emptyGlyph = unicode ? "\xe2\x96\x91" : "-";  // ░
    const std::string fillPart = repeatGlyph(fullGlyph, filled);
    const std::string emptyPart = repeatGlyph(emptyGlyph, width - filled);
    return "[" + (complete ? green(fillPart) : cyan(fillPart)) + dim(emptyPart) + "]";
}

} // namespace style
