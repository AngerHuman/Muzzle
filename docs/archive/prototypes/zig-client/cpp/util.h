#pragma once

#include <cstddef>
#include <nlohmann/json.hpp>
#include <string>

using Json = nlohmann::ordered_json;

std::string redact(const std::string& text, const std::string& secret);
std::string truncateText(const std::string& text, std::size_t maxBytes);

// dump(-1) / dump(2) with invalid UTF-8 replaced by U+FFFD, mirroring
// JSON.stringify(x) and JSON.stringify(x, null, 2) in clients/basic.
std::string dumpCompact(const Json& value);
std::string dumpPretty(const Json& value);
