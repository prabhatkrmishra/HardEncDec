#pragma once

#ifndef CLI_STYLE_H
#define CLI_STYLE_H

#include <cstddef>
#include <string>
#include <string_view>

bool isOutputInteractive();
bool isErrorInteractive();
bool supportsAnsi(bool errorStream = false);
bool supportsColor(bool errorStream = false);
bool supportsUnicode();
size_t terminalWidth();
std::string formatDuration(double seconds);

namespace style {

std::string bold(std::string_view text, bool errorStream = false);
std::string dim(std::string_view text, bool errorStream = false);
std::string red(std::string_view text, bool errorStream = false);
std::string green(std::string_view text, bool errorStream = false);
std::string yellow(std::string_view text, bool errorStream = false);
std::string cyan(std::string_view text, bool errorStream = false);
std::string boldCyan(std::string_view text, bool errorStream = false);

size_t lineWidth();
std::string rule(size_t width = 48);
std::string banner(std::string_view title, std::string_view subtitle);
std::string section(std::string_view title, size_t width = 48);
std::string field(std::string_view label, std::string_view value, int width);
std::string spinnerFrame(size_t index);
std::string derivationLine(size_t frame, double elapsed);
std::string progressBar(double fraction, size_t width, bool complete);

inline constexpr std::string_view clearLine = "\r\033[2K";
inline constexpr std::string_view clearScreen = "\033[2J\033[H";

} // namespace style

#endif
