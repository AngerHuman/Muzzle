#pragma once

#include <cstddef>
#include <string>

// Matches the default of the official Go and Rust MCP SDKs.
constexpr std::size_t kMaxMessageBytes = 16 * 1024 * 1024;

struct Line {
    std::string text;
    bool oversized = false;
    bool eof = false;
};

// Buffered newline-delimited reader with a hard size limit.
//
// An oversized line is dropped and the reader resynchronises to the next '\n',
// so the session stays usable — the same policy as the official Rust MCP SDK.
// Bytes past the newline stay in the internal buffer for the next call.
class LineReader {
public:
    explicit LineReader(int fd);

    Line readLine(std::size_t maxBytes = kMaxMessageBytes);

private:
    int fd_;
    std::string pending_;
};
