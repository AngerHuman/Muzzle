#pragma once

#include <string>

#include "api.h"
#include "util.h"

struct Outcome {
    bool ok = false;
    std::string text;
    std::string failure;
};

Outcome executeTool(Api& api, const std::string& name, const Json& args);
