#include "tools.h"

#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <utility>
#include <vector>

extern char** environ;

namespace {

constexpr const char* kSecretPlaceholder = "{{SECRET}}";

struct CommandResult {
    bool ok = false;
    int exitCode = 0;
    std::string stdoutText;
    std::string stderrText;
    std::string failure;
};

Outcome fail(std::string message) {
    Outcome outcome;
    outcome.ok = false;
    outcome.failure = std::move(message);
    return outcome;
}

Outcome succeed(std::string text) {
    Outcome outcome;
    outcome.ok = true;
    outcome.text = std::move(text);
    return outcome;
}

std::optional<std::string> argString(const Json& args, const char* key) {
    if (!args.is_object()) {
        return std::nullopt;
    }

    const auto item = args.find(key);
    if (item == args.end() || !item->is_string()) {
        return std::nullopt;
    }

    return item->get<std::string>();
}

std::vector<std::string> argStrings(const Json& args, const char* key) {
    std::vector<std::string> values;
    if (!args.is_object()) {
        return values;
    }

    const auto item = args.find(key);
    if (item == args.end() || !item->is_array()) {
        return values;
    }

    values.reserve(item->size());
    for (const auto& element : *item) {
        values.push_back(element.is_string() ? element.get<std::string>() : std::string());
    }
    return values;
}

std::string replacePlaceholder(const std::string& text, const std::string& secret) {
    const std::string placeholder = kSecretPlaceholder;

    std::string result;
    result.reserve(text.size());

    std::size_t position = 0;
    while (true) {
        const auto found = text.find(placeholder, position);
        if (found == std::string::npos) {
            result.append(text, position, std::string::npos);
            break;
        }
        result.append(text, position, found - position);
        result.append(secret);
        position = found + placeholder.size();
    }

    return result;
}

std::optional<std::string> resolveExecutable(const std::string& command) {
    if (command.empty()) {
        return std::nullopt;
    }

    if (command.find('/') != std::string::npos) {
        if (::access(command.c_str(), X_OK) == 0) {
            return command;
        }
        return std::nullopt;
    }

    const char* path = std::getenv("PATH");
    if (path == nullptr) {
        return std::nullopt;
    }

    std::string_view rest(path);
    while (true) {
        const auto colon = rest.find(':');
        const auto directory = rest.substr(0, colon);
        const std::string base = directory.empty() ? std::string(".") : std::string(directory);
        const std::string candidate = base + "/" + command;

        if (::access(candidate.c_str(), X_OK) == 0) {
            return candidate;
        }

        if (colon == std::string_view::npos) {
            break;
        }
        rest.remove_prefix(colon + 1);
    }

    return std::nullopt;
}

CommandResult runCommand(const std::string& command,
                         const std::vector<std::string>& args,
                         const std::string& cwd,
                         const std::string& envVar,
                         const std::string& secret) {
    CommandResult result;

    const auto executable = resolveExecutable(command);
    if (!executable.has_value()) {
        result.failure = "Executable not found in $PATH: \"" + command + "\"";
        return result;
    }

    std::vector<std::string> environment;
    const std::string prefix = envVar + "=";
    for (char** entry = environ; entry != nullptr && *entry != nullptr; ++entry) {
        if (std::strncmp(*entry, prefix.c_str(), prefix.size()) != 0) {
            environment.emplace_back(*entry);
        }
    }
    environment.push_back(prefix + secret);

    std::vector<std::string> arguments;
    arguments.reserve(args.size() + 1);
    arguments.push_back(command);
    arguments.insert(arguments.end(), args.begin(), args.end());

    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (auto& argument : arguments) {
        argv.push_back(argument.data());
    }
    argv.push_back(nullptr);

    std::vector<char*> envp;
    envp.reserve(environment.size() + 1);
    for (auto& entry : environment) {
        envp.push_back(entry.data());
    }
    envp.push_back(nullptr);

    int outPipe[2];
    int errPipe[2];
    if (::pipe(outPipe) != 0) {
        result.failure = "Failed to spawn command: pipe";
        return result;
    }
    if (::pipe(errPipe) != 0) {
        ::close(outPipe[0]);
        ::close(outPipe[1]);
        result.failure = "Failed to spawn command: pipe";
        return result;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(outPipe[0]);
        ::close(outPipe[1]);
        ::close(errPipe[0]);
        ::close(errPipe[1]);
        result.failure = "Failed to spawn command: fork";
        return result;
    }

    if (pid == 0) {
        ::dup2(outPipe[1], STDOUT_FILENO);
        ::dup2(errPipe[1], STDERR_FILENO);
        ::close(outPipe[0]);
        ::close(outPipe[1]);
        ::close(errPipe[0]);
        ::close(errPipe[1]);

        if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) {
            ::_exit(126);
        }

        ::execve(executable->c_str(), argv.data(), envp.data());
        ::_exit(127);
    }

    ::close(outPipe[1]);
    ::close(errPipe[1]);

    struct pollfd fds[2] = {
        {outPipe[0], POLLIN, 0},
        {errPipe[0], POLLIN, 0},
    };
    std::string* sinks[2] = {&result.stdoutText, &result.stderrText};
    int openCount = 2;

    while (openCount > 0) {
        const int ready = ::poll(fds, 2, -1);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        for (int index = 0; index < 2; ++index) {
            if (fds[index].fd < 0) {
                continue;
            }
            if ((fds[index].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }

            char buffer[4096];
            const ssize_t count = ::read(fds[index].fd, buffer, sizeof buffer);
            if (count > 0) {
                sinks[index]->append(buffer, static_cast<std::size_t>(count));
            } else if (count == 0 || errno != EINTR) {
                ::close(fds[index].fd);
                fds[index].fd = -1;
                --openCount;
            }
        }
    }

    int status = 0;
    ::waitpid(pid, &status, 0);

    result.ok = true;
    if (WIFEXITED(status)) {
        result.exitCode = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.exitCode = 128 + WTERMSIG(status);
    }

    return result;
}

bool fetchSecret(Api& api, const std::string& key, std::string& secret, std::string& failure) {
    HttpResult response = api.getSecret(key);
    if (!response.ok) {
        failure = response.failure;
        return false;
    }

    try {
        Json parsed = Json::parse(response.response.body);
        if (!parsed.is_string()) {
            failure = "Invalid JSON response: " + truncateText(response.response.body, 512);
            return false;
        }
        secret = parsed.get<std::string>();
        return true;
    } catch (const Json::exception&) {
        failure = "Invalid JSON response: " + truncateText(response.response.body, 512);
        return false;
    }
}

std::vector<std::pair<std::string, std::string>> resolveHeaders(const Json& args,
                                                                const std::string& secret) {
    std::vector<std::pair<std::string, std::string>> headers;

    if (!args.is_object()) {
        return headers;
    }

    const auto item = args.find("headers");
    if (item == args.end() || !item->is_object()) {
        return headers;
    }

    for (auto entry = item->begin(); entry != item->end(); ++entry) {
        if (!entry.value().is_string()) {
            continue;
        }
        headers.emplace_back(entry.key(), replacePlaceholder(entry.value().get<std::string>(), secret));
    }

    return headers;
}

Outcome plain(Api& api, const Json& args) {
    const auto key = argString(args, "key");
    if (!key.has_value() || key->empty()) {
        return fail("Key is required");
    }

    std::string secret;
    std::string failure;
    if (!fetchSecret(api, *key, secret, failure)) {
        return fail(std::move(failure));
    }

    return succeed(std::move(secret));
}

Outcome list(Api& api) {
    HttpResult response = api.listSecrets();
    if (!response.ok) {
        return fail(response.failure);
    }

    try {
        Json parsed = Json::parse(response.response.body);
        if (!parsed.is_array()) {
            return fail("Invalid JSON response: expected an array");
        }
        return succeed(dumpPretty(parsed));
    } catch (const Json::exception&) {
        return fail("Invalid JSON response: " + truncateText(response.response.body, 512));
    }
}

Outcome inject(Api& api, const Json& args) {
    const auto key = argString(args, "key");
    if (!key.has_value() || key->empty()) {
        return fail("key is required");
    }

    const auto envVar = argString(args, "envVar");
    if (!envVar.has_value() || envVar->empty()) {
        return fail("envVar is required");
    }

    const auto command = argString(args, "command");
    if (!command.has_value() || command->empty()) {
        return fail("command is required");
    }

    std::string secret;
    std::string failure;
    if (!fetchSecret(api, *key, secret, failure)) {
        return fail(std::move(failure));
    }

    const auto cwd = argString(args, "cwd");
    const CommandResult result =
        runCommand(*command, argStrings(args, "args"), cwd.value_or(""), *envVar, secret);
    if (!result.ok) {
        return fail(result.failure);
    }

    Json output = Json::object();
    output["exitCode"] = result.exitCode;
    output["stdout"] = redact(result.stdoutText, secret);
    output["stderr"] = redact(result.stderrText, secret);

    return succeed(dumpPretty(output));
}

Outcome rest(Api& api, const Json& args) {
    const auto key = argString(args, "key");
    if (!key.has_value() || key->empty()) {
        return fail("key is required");
    }

    const auto url = argString(args, "url");
    if (!url.has_value() || url->empty()) {
        return fail("url is required");
    }

    std::string method = argString(args, "method").value_or("GET");
    std::transform(method.begin(), method.end(), method.begin(), [](unsigned char character) {
        return static_cast<char>(std::toupper(character));
    });

    std::string secret;
    std::string failure;
    if (!fetchSecret(api, *key, secret, failure)) {
        return fail(std::move(failure));
    }

    std::optional<std::string> body;
    if (args.is_object()) {
        const auto item = args.find("body");
        if (item != args.end() && item->is_string()) {
            body = replacePlaceholder(item->get<std::string>(), secret);
        }
    }

    // Same guard as the other clients: Bun's fetch rejects this.
    if (body.has_value() && (method == "GET" || method == "HEAD")) {
        return fail("fetch() request with GET/HEAD method cannot have body.");
    }

    const HttpResult response =
        api.fetch(method, replacePlaceholder(*url, secret), resolveHeaders(args, secret), body);
    if (!response.ok) {
        return fail(redact(response.failure, secret));
    }

    Json output = Json::object();
    output["status"] = response.response.status;
    output["statusText"] = response.response.statusText;
    output["body"] = redact(response.response.body, secret);

    return succeed(dumpPretty(output));
}

}  // namespace

Outcome executeTool(Api& api, const std::string& name, const Json& args) {
    if (name == "get_plain_secret") {
        return plain(api, args);
    }
    if (name == "list_secrets") {
        return list(api);
    }
    if (name == "inject_secret") {
        return inject(api, args);
    }
    if (name == "rest_request") {
        return rest(api, args);
    }
    return fail("Tool " + name + " not found");
}
