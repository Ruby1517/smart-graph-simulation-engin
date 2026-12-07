#include "Timestamp.h"

#include <array>
#include <charconv>
#include <cstdio>
#include <ctime>
#include <stdexcept>

namespace {

constexpr std::int64_t secondsPerDay = 86'400;
constexpr std::int32_t nanosPerSecond = 1'000'000'000;

constexpr std::int64_t daysBeforeYear(int year) {
    const auto previous = static_cast<std::int64_t>(year) - 1;
    return 365 * previous + previous / 4 - previous / 100 + previous / 400;
}

constexpr auto epochDay = daysBeforeYear(1970);
constexpr auto minSeconds = -epochDay * secondsPerDay;
constexpr auto maxSeconds = (daysBeforeYear(10000) - epochDay) * secondsPerDay - 1;
constexpr std::array<int, 12> daysBeforeMonth = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};

bool leapYear(int year) {
    return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
}

int digits(std::string_view value) {
    int result = 0;
    for (const char digit : value) {
        if (digit < '0' || digit > '9') return -1;
        result = result * 10 + (digit - '0');
    }
    return result;
}

std::int32_t fraction(std::string_view value) {
    if (value.empty() || value.size() > 9) {
        throw std::invalid_argument("Timestamp fractions require 1–9 decimal digits");
    }
    auto nanos = digits(value);
    if (nanos < 0) throw std::invalid_argument("Invalid timestamp fraction");
    for (auto i = value.size(); i < 9; ++i) nanos *= 10;
    return nanos;
}

UtcInstant inRange(std::int64_t seconds, std::int32_t nanos) {
    if (seconds < minSeconds || seconds > maxSeconds) {
        throw std::invalid_argument("UTC timestamp is outside years 0001–9999");
    }
    return {seconds, nanos};
}

} // namespace

UtcInstant parseCsvTimestamp(std::string_view timestamp) {
    if (timestamp.size() < 19 || timestamp[4] != '-' || timestamp[7] != '-' ||
        (timestamp[10] != ' ' && timestamp[10] != 'T') ||
        timestamp[13] != ':' || timestamp[16] != ':') {
        throw std::invalid_argument("Invalid CSV timestamp format; use YYYY-MM-DD HH:MM:SS with optional fraction and UTC offset");
    }

    const int year = digits(timestamp.substr(0, 4));
    const int month = digits(timestamp.substr(5, 2));
    const int day = digits(timestamp.substr(8, 2));
    const int hour = digits(timestamp.substr(11, 2));
    const int minute = digits(timestamp.substr(14, 2));
    const int second = digits(timestamp.substr(17, 2));
    if (year < 1 || month < 1 || month > 12 || day < 1 ||
        hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
        throw std::invalid_argument("Invalid CSV timestamp date or time");
    }

    const int monthStart = daysBeforeMonth[month - 1];
    const int monthEnd = month == 12 ? 365 : daysBeforeMonth[month];
    const bool leap = leapYear(year);
    if (day > monthEnd - monthStart + (leap && month == 2)) {
        throw std::invalid_argument("Invalid CSV timestamp calendar date");
    }
    const auto days = daysBeforeYear(year) - epochDay + monthStart + (leap && month > 2) + day - 1;
    const auto seconds = days * secondsPerDay + hour * 3600 + minute * 60 + second;

    auto suffix = timestamp.substr(19);
    std::int32_t nanos = 0;
    if (!suffix.empty() && suffix.front() == '.') {
        suffix.remove_prefix(1);
        const auto end = suffix.find_first_not_of("0123456789");
        nanos = fraction(suffix.substr(0, end));
        suffix.remove_prefix(end == std::string_view::npos ? suffix.size() : end);
    }
    if (suffix.empty() || suffix == "Z") return inRange(seconds, nanos);

    if (suffix.size() != 6 || (suffix[0] != '+' && suffix[0] != '-') || suffix[3] != ':') {
        throw std::invalid_argument("Invalid or ambiguous CSV timezone; use Z or a numeric offset ±HH:MM");
    }
    const int offsetHour = digits(suffix.substr(1, 2));
    const int offsetMinute = digits(suffix.substr(4, 2));
    if (offsetHour < 0 || offsetHour > 23 || offsetMinute < 0 || offsetMinute > 59) {
        throw std::invalid_argument("Invalid CSV timestamp UTC offset");
    }
    if (suffix == "-00:00") {
        throw std::invalid_argument("Unknown CSV timestamp offset -00:00; use Z for UTC");
    }
    const auto offset = offsetHour * 3600 + offsetMinute * 60;
    return inRange(seconds + (suffix[0] == '-' ? offset : -offset), nanos);
}

UtcInstant parseZeekTimestamp(std::string_view timestamp) {
    if (timestamp.empty()) throw std::invalid_argument("Missing Zeek Unix timestamp");
    const bool negative = timestamp.front() == '-';
    if (negative) timestamp.remove_prefix(1);
    const auto dot = timestamp.find('.');
    const auto integer = timestamp.substr(0, dot);

    std::int64_t seconds = 0;
    const auto end = integer.data() + integer.size();
    const auto result = std::from_chars(integer.data(), end, seconds);
    if (integer.empty() || integer.front() < '0' || integer.front() > '9' ||
        result.ec != std::errc{} || result.ptr != end) {
        throw std::invalid_argument("Invalid Zeek Unix timestamp; use decimal seconds");
    }
    if (seconds > maxSeconds) {
        throw std::invalid_argument("Zeek Unix timestamp is outside supported UTC years");
    }
    const auto nanos = dot == std::string_view::npos ? 0 : fraction(timestamp.substr(dot + 1));
    if (negative && nanos != 0) return inRange(-seconds - 1, nanosPerSecond - nanos);
    return inRange(negative ? -seconds : seconds, nanos);
}

std::string formatUtcTimestamp(UtcInstant timestamp) {
    const auto seconds = static_cast<std::time_t>(timestamp.seconds);
    std::tm utc{};
    if (!::gmtime_r(&seconds, &utc)) {
        throw std::runtime_error("Cannot format UTC observation timestamp");
    }
    char date[32];
    const int size = std::snprintf(date, sizeof(date), "%04d-%02d-%02dT%02d:%02d:%02d",
        utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec);
    if (size != 19) throw std::runtime_error("Cannot format UTC observation timestamp");

    std::string output(date);
    if (timestamp.nanoseconds != 0) {
        char digits[12];
        std::snprintf(digits, sizeof(digits), "%09d", timestamp.nanoseconds);
        std::string subseconds(digits);
        subseconds.erase(subseconds.find_last_not_of('0') + 1);
        output += '.' + subseconds;
    }
    return output + 'Z';
}
