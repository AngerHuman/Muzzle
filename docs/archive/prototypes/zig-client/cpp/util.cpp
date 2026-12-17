#include "util.h"

#include <string_view>

namespace {
constexpr std::string_view kRedacted = "[REDACTED]";
}

std::string redact(const std::string& text, const std::string& secret) {
    if (secret.empty()) {
        return text;
    }

    std::string result;
    result.reserve(text.size());

    std::size_t position = 0;
    while (true) {
        const auto found = text.find(secret, position);
        if (found == std::string::npos) {
            result.append(text, position, std::string::npos);
            break;
        }
        result.append(text, position, found - position);
        result.append(kRedacted);
        position = found + secret.size();
    }

    return result;
}

std::string truncateText(const std::string& text, std::size_t maxBytes) {
    if (text.size() <= maxBytes) {
        return text;
    }

    std::size_t end = maxBytes;
    while (end > 0 && (static_cast<unsigned char>(text[end]) & 0xC0) == 0x80) {
        --end;
    }
    return text.substr(0, end);
}

std::string dumpCompact(const Json& value) {
    return value.dump(-1, ' ', false, Json::error_handler_t::replace);
}

std::string dumpPretty(const Json& value) {
    return value.dump(2, ' ', false, Json::error_handler_t::replace);
}
