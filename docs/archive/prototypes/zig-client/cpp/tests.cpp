#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

#include "framing.h"
#include "util.h"

namespace {

int failures = 0;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
            ++failures;                                                        \
        }                                                                      \
    } while (0)

struct Collected {
    std::vector<std::string> lines;
    int oversized = 0;
};

Collected readAll(const std::string& input, std::size_t maxBytes = kMaxMessageBytes) {
    int fds[2];
    if (::pipe(fds) != 0) {
        std::perror("pipe");
        std::exit(1);
    }

    std::size_t written = 0;
    while (written < input.size()) {
        const ssize_t count = ::write(fds[1], input.data() + written, input.size() - written);
        if (count <= 0) {
            break;
        }
        written += static_cast<std::size_t>(count);
    }
    ::close(fds[1]);

    Collected collected;
    LineReader reader(fds[0]);

    while (true) {
        Line line = reader.readLine(maxBytes);
        if (line.oversized) {
            ++collected.oversized;
            continue;
        }
        if (line.eof) {
            break;
        }
        collected.lines.push_back(std::move(line.text));
    }

    ::close(fds[0]);
    return collected;
}

void checkLines(const Collected& collected, const std::vector<std::string>& expected) {
    CHECK(collected.lines == expected);
}

void testFraming() {
    checkLines(readAll("one\ntwo\n"), {"one", "two"});
    checkLines(readAll("abcd\n", 4), {"abcd"});
    checkLines(readAll("abc\r\n"), {"abc\r"});
    checkLines(readAll("abc"), {"abc"});

    const auto oversized = readAll("aa\n0123456789\nbb\n", 4);
    checkLines(oversized, {"aa", "bb"});
    CHECK(oversized.oversized == 1);

    const auto oversizedTail = readAll("0123456789", 4);
    checkLines(oversizedTail, {});
    CHECK(oversizedTail.oversized == 1);

    const auto empty = readAll("");
    checkLines(empty, {});
    CHECK(empty.oversized == 0);

    const auto longLine = readAll(std::string(100, 'a') + "\n", 200);
    checkLines(longLine, {std::string(100, 'a')});
}

void testJson() {
    Json object = Json::object();
    object["exitCode"] = 0;
    object["stdout"] = "out:[REDACTED]\n";
    object["stderr"] = "err:[REDACTED]\n";

    CHECK(dumpPretty(object) ==
          "{\n"
          "  \"exitCode\": 0,\n"
          "  \"stdout\": \"out:[REDACTED]\\n\",\n"
          "  \"stderr\": \"err:[REDACTED]\\n\"\n"
          "}");

    Json array = Json::array({"media_key", "worker_pass"});
    CHECK(dumpPretty(array) ==
          "[\n"
          "  \"media_key\",\n"
          "  \"worker_pass\"\n"
          "]");

    CHECK(dumpPretty(Json::array()) == "[]");
    CHECK(dumpPretty(Json::object()) == "{}");

    const std::string special = "a\"b\\c\nd\te\x01f<g&h";
    CHECK(dumpCompact(Json(special)) == "\"a\\\"b\\\\c\\nd\\te\\u001f<g&h\"");

    CHECK(dumpCompact(Json(std::string("ok\xff"))) == "\"ok\uFFFD\"");
}

void testRedaction() {
    CHECK(redact("a-SECRET-b-SECRET", "SECRET") == "a-[REDACTED]-b-[REDACTED]");
    CHECK(redact("plain", "") == "plain");
}

void testTruncate() {
    CHECK(truncateText("short", 10) == "short");
    CHECK(truncateText("hello", 3) == "hel");
    // "àáâãäå" is two bytes per character.
    CHECK(truncateText("àáâãäå", 5) == "àá");
    CHECK(truncateText("àáâãäå", 6) == "àáâ");
}

}  // namespace

int main() {
    testFraming();
    testJson();
    testRedaction();
    testTruncate();

    if (failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    std::printf("all checks passed\n");
    return 0;
}
