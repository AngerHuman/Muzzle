#include "config.h"

#include "config_build.h"

#include <cstdlib>

std::optional<Config> loadConfig(std::string& error) {
    std::string baseUrl = MUZZLE_EMBEDDED_BASE_URL;
    if (baseUrl.empty()) {
        if (const char* value = std::getenv("BASE_URL")) {
            baseUrl = value;
        }
    }

    std::string token = MUZZLE_EMBEDDED_TOKEN;
    if (token.empty()) {
        if (const char* value = std::getenv("TOKEN")) {
            token = value;
        }
    }

    if (baseUrl.empty()) {
        error = "BASE_URL is required";
        return std::nullopt;
    }
    if (token.empty()) {
        error = "TOKEN is required";
        return std::nullopt;
    }

    return Config{std::move(baseUrl), std::move(token)};
}
