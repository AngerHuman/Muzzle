#include <curl/curl.h>
#include <unistd.h>

#include <cstdio>
#include <string>

#include "api.h"
#include "config.h"
#include "framing.h"
#include "tools.h"
#include "tools_json.h"
#include "util.h"

namespace {

constexpr const char* kLogPrefix = "[muzzle-mcp]";

constexpr const char* kInitializeJson =
    R"({"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"muzzle","version":"1.0.0"}})";

void logLine(const std::string& message) {
    std::fprintf(stderr, "%s %s\n", kLogPrefix, message.c_str());
}

std::string trim(const std::string& text) {
    const auto begin = text.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) {
        return {};
    }
    const auto end = text.find_last_not_of(" \t\r\n");
    return text.substr(begin, end - begin + 1);
}

void respond(bool hasId, const Json& id, const char* key, const Json& value) {
    Json envelope = Json::object();
    envelope["jsonrpc"] = "2.0";
    if (hasId) {
        envelope["id"] = id;
    }
    envelope[key] = value;

    const std::string payload = dumpCompact(envelope);
    logLine(">>> " + truncateText(payload, 300));

    std::fwrite(payload.data(), 1, payload.size(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

void respondResult(bool hasId, const Json& id, const Json& result) {
    respond(hasId, id, "result", result);
}

void respondError(bool hasId, const Json& id, int code, const std::string& message) {
    Json error = Json::object();
    error["code"] = code;
    error["message"] = message;
    respond(hasId, id, "error", error);
}

const Json& initializeResult() {
    static const Json value = Json::parse(kInitializeJson);
    return value;
}

const Json& toolsResult() {
    static const Json value = Json::parse(kToolsJson);
    return value;
}

void handleToolCall(Api& api,
                    bool initialized,
                    bool hasId,
                    const Json& id,
                    const Json& message) {
    if (!initialized) {
        respondError(hasId, id, -32002, "Server not initialized");
        return;
    }

    bool namePresent = false;
    std::string name;
    Json args = Json::object();

    if (message.contains("params") && message["params"].is_object()) {
        const Json& params = message["params"];
        if (params.contains("name") && params["name"].is_string()) {
            name = params["name"].get<std::string>();
            namePresent = true;
        }
        if (params.contains("arguments")) {
            args = params["arguments"];
        }
    }

    if (!namePresent) {
        respondError(hasId, id, -32000, "Tool undefined not found");
        return;
    }

    const Outcome outcome = executeTool(api, name, args);
    if (!outcome.ok) {
        respondError(hasId, id, -32000, outcome.failure);
        return;
    }

    Json part = Json::object();
    part["type"] = "text";
    part["text"] = outcome.text;

    Json content = Json::object();
    content["content"] = Json::array({part});

    respondResult(hasId, id, content);
}

void handleLine(Api& api, bool& initialized, const std::string& raw) {
    const std::string trimmed = trim(raw);
    if (trimmed.empty()) {
        return;
    }

    Json message;
    try {
        message = Json::parse(trimmed);
    } catch (const Json::exception&) {
        logLine("Failed to parse: " + truncateText(trimmed, 200));
        return;
    }

    // Valid JSON that is not an object is ignored silently, like the others.
    if (!message.is_object()) {
        return;
    }

    const bool hasId = message.contains("id");
    const Json id = hasId ? message["id"] : Json();

    if (!message.contains("method") || !message["method"].is_string()) {
        if (!hasId) {
            return;
        }
        std::string unknown = "undefined";
        if (message.contains("method")) {
            unknown = dumpCompact(message["method"]);
        }
        respondError(true, id, -32601, "Unknown method: " + unknown);
        return;
    }

    const std::string method = message["method"].get<std::string>();

    if (method == "initialize") {
        respondResult(hasId, id, initializeResult());
    } else if (method == "notifications/initialized") {
        initialized = true;
        logLine("Server initialized");
    } else if (method == "tools/list") {
        respondResult(hasId, id, toolsResult());
    } else if (method == "tools/call") {
        handleToolCall(api, initialized, hasId, id, message);
    } else if (method == "ping") {
        if (hasId) {
            respondResult(hasId, id, Json::object());
        }
    } else if (method == "resources/list") {
        if (hasId) {
            respondResult(hasId, id, Json::parse(R"({"resources":[]})"));
        }
    } else if (method == "prompts/list") {
        if (hasId) {
            respondResult(hasId, id, Json::parse(R"({"prompts":[]})"));
        }
    } else if (method == "notifications/cancelled") {
        if (hasId) {
            respondResult(hasId, id, Json::object());
        }
    } else {
        if (hasId) {
            respondError(hasId, id, -32601, "Unknown method: " + method);
        }
    }
}

}  // namespace

int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);

    std::string configError;
    const auto config = loadConfig(configError);
    if (!config.has_value()) {
        logLine(configError);
        curl_global_cleanup();
        return 1;
    }

    try {
        Api api(config->baseUrl, config->token);
        LineReader reader(STDIN_FILENO);
        bool initialized = false;

        while (true) {
            Line line = reader.readLine();
            if (line.oversized) {
                logLine("Incoming message exceeded " + std::to_string(kMaxMessageBytes) +
                        " bytes, discarding");
                continue;
            }
            if (line.eof) {
                break;
            }

            handleLine(api, initialized, line.text);
        }
    } catch (const std::exception& error) {
        logLine(std::string("Fatal: ") + error.what());
        curl_global_cleanup();
        return 1;
    }

    curl_global_cleanup();
    return 0;
}
