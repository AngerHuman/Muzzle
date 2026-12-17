#pragma once

#include <optional>
#include <string>

struct Config {
    std::string baseUrl;
    std::string token;
};

// Values are baked in by build.sh through a generated config_build.h; the
// environment is used as a fallback for local builds.
std::optional<Config> loadConfig(std::string& error);
