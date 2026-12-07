#pragma once

#include <cstdint>
#include <string>
#include <string_view>

// Floor Unix seconds and a nonnegative nanosecond offset into that second.
struct UtcInstant {
    std::int64_t seconds;
    std::int32_t nanoseconds;
};

constexpr bool operator==(UtcInstant lhs, UtcInstant rhs) {
    return lhs.seconds == rhs.seconds && lhs.nanoseconds == rhs.nanoseconds;
}

constexpr bool operator<(UtcInstant lhs, UtcInstant rhs) {
    return lhs.seconds < rhs.seconds ||
           (lhs.seconds == rhs.seconds && lhs.nanoseconds < rhs.nanoseconds);
}

UtcInstant parseCsvTimestamp(std::string_view timestamp);
UtcInstant parseZeekTimestamp(std::string_view timestamp);
std::string formatUtcTimestamp(UtcInstant timestamp);
