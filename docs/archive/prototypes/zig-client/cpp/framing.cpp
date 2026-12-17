#include "framing.h"

#include <cerrno>
#include <unistd.h>

LineReader::LineReader(int fd) : fd_(fd) {}

Line LineReader::readLine(std::size_t maxBytes) {
    std::string buffer = std::move(pending_);
    pending_.clear();

    char chunk[64 * 1024];
    bool oversized = false;

    while (true) {
        const auto newline = buffer.find('\n');

        if (newline != std::string::npos) {
            std::string line = buffer.substr(0, newline);
            buffer.erase(0, newline + 1);
            pending_ = std::move(buffer);

            if (oversized || line.size() > maxBytes) {
                Line result;
                result.oversized = true;
                return result;
            }

            Line result;
            result.text = std::move(line);
            return result;
        }

        if (oversized) {
            // Still skipping the tail of a line that was already rejected.
            buffer.clear();
        } else if (buffer.size() > maxBytes) {
            oversized = true;
            buffer.clear();
            buffer.shrink_to_fit();
        }

        ssize_t count = ::read(fd_, chunk, sizeof chunk);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            pending_.clear();
            Line result;
            result.eof = true;
            return result;
        }

        if (count == 0) {
            pending_.clear();

            if (oversized || buffer.size() > maxBytes) {
                Line result;
                result.oversized = true;
                return result;
            }

            if (buffer.empty()) {
                Line result;
                result.eof = true;
                return result;
            }

            Line result;
            result.text = std::move(buffer);
            return result;
        }

        buffer.append(chunk, static_cast<std::size_t>(count));
    }
}
