#include "api.h"

#include <stdexcept>
#include <string_view>

namespace {

std::size_t writeCallback(char* data, std::size_t size, std::size_t count, void* userdata) {
    const std::size_t length = size * count;
    static_cast<std::string*>(userdata)->append(data, length);
    return length;
}

// The reason phrase is not exposed by libcurl, so it is taken from the status
// line of the final response (redirects produce several status lines).
std::size_t headerCallback(char* data, std::size_t size, std::size_t count, void* userdata) {
    const std::size_t length = size * count;
    const std::string_view line(data, length);

    if (line.rfind("HTTP/", 0) == 0) {
        const auto firstSpace = line.find(' ');
        if (firstSpace != std::string_view::npos) {
            const auto secondSpace = line.find(' ', firstSpace + 1);
            const auto crlf = line.find("\r\n");
            const auto stop = crlf == std::string_view::npos ? line.size() : crlf;

            auto* statusText = static_cast<std::string*>(userdata);
            if (secondSpace != std::string_view::npos && secondSpace + 1 <= stop) {
                *statusText = std::string(line.substr(secondSpace + 1, stop - (secondSpace + 1)));
            } else {
                statusText->clear();
            }
        }
    }

    return length;
}

std::string networkMessage(CURLcode code, const char* errorBuffer) {
    switch (code) {
        case CURLE_COULDNT_CONNECT:
            return "ECONNREFUSED: Unable to connect. Is the computer able to access the url?";
        case CURLE_COULDNT_RESOLVE_HOST:
            return "ENOTFOUND: Unable to resolve the hostname.";
        case CURLE_OPERATION_TIMEDOUT:
            return "ETIMEDOUT: The operation timed out.";
        default:
            break;
    }

    if (errorBuffer != nullptr && *errorBuffer != '\0') {
        return std::string("network error: ") + errorBuffer;
    }
    return std::string("network error: ") + curl_easy_strerror(code);
}

}  // namespace

Api::Api(std::string baseUrl, std::string token)
    : baseUrl_(std::move(baseUrl)), token_(std::move(token)) {
    handle_ = curl_easy_init();
    if (handle_ == nullptr) {
        throw std::runtime_error("curl_easy_init failed");
    }
}

Api::~Api() {
    if (handle_ != nullptr) {
        curl_easy_cleanup(handle_);
    }
}

HttpResult Api::listSecrets() {
    return authenticatedGet(baseUrl_ + "/_temp/secret");
}

HttpResult Api::getSecret(const std::string& key) {
    return authenticatedGet(baseUrl_ + "/_temp/secret/" + key);
}

HttpResult Api::authenticatedGet(const std::string& url) {
    const std::vector<std::pair<std::string, std::string>> headers = {
        {"content-type", "application/json"},
        {"x-token", token_},
    };

    HttpResult result = fetch("GET", url, headers, std::nullopt);
    if (!result.ok) {
        return result;
    }

    if (result.response.status < 200 || result.response.status >= 300) {
        result.ok = false;
        result.failure = "HTTP " + std::to_string(result.response.status) + " " +
                         result.response.statusText + ": " + result.response.body;
    }

    return result;
}

HttpResult Api::fetch(const std::string& method,
                      const std::string& url,
                      const std::vector<std::pair<std::string, std::string>>& headers,
                      const std::optional<std::string>& body) {
    curl_easy_reset(handle_);

    char errorBuffer[CURL_ERROR_SIZE];
    errorBuffer[0] = '\0';

    std::string responseBody;
    std::string statusText;

    curl_easy_setopt(handle_, CURLOPT_ERRORBUFFER, errorBuffer);
    curl_easy_setopt(handle_, CURLOPT_URL, url.c_str());
    curl_easy_setopt(handle_, CURLOPT_CUSTOMREQUEST, method.c_str());
    curl_easy_setopt(handle_, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(handle_, CURLOPT_MAXREDIRS, 10L);
    curl_easy_setopt(handle_, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(handle_, CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(handle_, CURLOPT_WRITEFUNCTION, writeCallback);
    curl_easy_setopt(handle_, CURLOPT_WRITEDATA, &responseBody);
    curl_easy_setopt(handle_, CURLOPT_HEADERFUNCTION, headerCallback);
    curl_easy_setopt(handle_, CURLOPT_HEADERDATA, &statusText);

    curl_slist* list = nullptr;
    for (const auto& [name, value] : headers) {
        list = curl_slist_append(list, (name + ": " + value).c_str());
    }
    // Avoid libcurl's implicit "Expect: 100-continue" on larger bodies.
    list = curl_slist_append(list, "Expect:");
    curl_easy_setopt(handle_, CURLOPT_HTTPHEADER, list);

    if (body.has_value()) {
        curl_easy_setopt(handle_, CURLOPT_POSTFIELDS, body->data());
        curl_easy_setopt(handle_, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body->size()));
    }

    const CURLcode code = curl_easy_perform(handle_);
    curl_slist_free_all(list);

    if (code != CURLE_OK) {
        HttpResult result;
        result.ok = false;
        result.failure = networkMessage(code, errorBuffer);
        return result;
    }

    long status = 0;
    curl_easy_getinfo(handle_, CURLINFO_RESPONSE_CODE, &status);

    HttpResult result;
    result.ok = true;
    result.response.status = status;
    result.response.statusText = std::move(statusText);
    result.response.body = std::move(responseBody);
    return result;
}
