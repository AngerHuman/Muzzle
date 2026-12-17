#pragma once

#include <curl/curl.h>

#include <optional>
#include <string>
#include <utility>
#include <vector>

struct Fetched {
    long status = 0;
    std::string statusText;
    std::string body;
};

struct HttpResult {
    bool ok = false;
    Fetched response;
    std::string failure;
};

// HTTP counterpart of clients/basic/src/api/http.ts, on libcurl.
class Api {
public:
    Api(std::string baseUrl, std::string token);
    ~Api();

    Api(const Api&) = delete;
    Api& operator=(const Api&) = delete;

    HttpResult getSecret(const std::string& key);
    HttpResult listSecrets();
    HttpResult fetch(const std::string& method,
                     const std::string& url,
                     const std::vector<std::pair<std::string, std::string>>& headers,
                     const std::optional<std::string>& body);

private:
    HttpResult authenticatedGet(const std::string& url);

    std::string baseUrl_;
    std::string token_;
    CURL* handle_ = nullptr;
};
