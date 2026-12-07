#include "PortScanDetector.h"
#include "Timestamp.h"

#include <cstdlib>
#include <ctime>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template <typename Parser>
void rejects(Parser parse, const char* value) {
    try {
        parse(value);
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error(std::string("Accepted invalid timestamp: ") + value);
}

void checkParsing() {
    const auto expected = UtcInstant{1767225600, 123456789};
    require(parseCsvTimestamp("2026-01-01 00:00:00.123456789") == expected,
            "Offset-free CSV must use UTC");
    require(parseCsvTimestamp("2025-12-31T18:30:00.123456789-05:30") == expected,
            "Offset conversion across year boundary failed");
    require(parseCsvTimestamp("2026-01-01T05:45:00.123456789+05:45") == expected,
            "Fractional-hour positive offset failed");
    require(parseZeekTimestamp("1767225600.123456789") == expected,
            "Zeek and CSV should represent the same nanosecond");
    require(formatUtcTimestamp(expected) == "2026-01-01T00:00:00.123456789Z",
            "UTC normalization lost precision");
    require(formatUtcTimestamp(parseZeekTimestamp("1767225600.120000000")) ==
            "2026-01-01T00:00:00.12Z", "Incorrect fractional zero trimming");
    require(parseZeekTimestamp("-0.000000001") == UtcInstant{-1, 999999999},
            "Negative Unix fraction must use floor seconds");
    require(formatUtcTimestamp(parseZeekTimestamp("-0.1")) == "1969-12-31T23:59:59.9Z",
            "Pre-epoch normalization failed");
    require(formatUtcTimestamp(parseZeekTimestamp("-62135596800")) == "0001-01-01T00:00:00Z",
            "Minimum UTC year rejected or misformatted");
    require(formatUtcTimestamp(parseCsvTimestamp("9999-12-31T23:59:59.999999999Z")) ==
            "9999-12-31T23:59:59.999999999Z", "Maximum UTC timestamp rejected or rounded");
    require(formatUtcTimestamp(parseCsvTimestamp("2000-02-29T00:00:00Z")) ==
            "2000-02-29T00:00:00Z", "Century leap year rejected");

    for (const auto value : {
        "", "0000-01-01T00:00:00Z", "2026-13-01T00:00:00Z",
        "1900-02-29T00:00:00Z", "2024-04-31T00:00:00Z", "2026-01-01T24:00:00Z",
        "2026-12-31T23:59:60Z", "2026-01-01T00:00:00.1234567890Z",
        "2026-01-01T00:00:00.Z", "2026-01-01T00:00:00+24:00",
        "2026-01-01T00:00:00+05:60", "2026-01-01T00:00:00-00:00",
        "2026-01-01T00:00:00+0530", "2026-11-01 01:30:00 PST",
        "2026-11-01 01:30:00 America/Los_Angeles", "2026-01-01 00:00:00 ",
        "0001-01-01T00:00:00+00:01", "9999-12-31T23:59:59-00:01",
    }) rejects(parseCsvTimestamp, value);

    for (const auto value : {
        "", "-", "1.", ".5", "+1", "1e3", "NaN", " 1", "1.1234567890",
        "253402300800", "-62135596800.000000001", "18446744073709551616",
    }) rejects(parseZeekTimestamp, value);
}

NetworkConnection event(const char* timestamp, std::uint16_t port) {
    return {timestamp, "A", "B", 1234, port, "TCP", 64};
}

void checkDetection() {
    const PortScanDetector detector(2, 1);
    std::vector<NetworkConnection> records = {
        event("1767225601.900000000", 443),
        event("2026-01-01T00:00:00.9Z", 80),
    };
    records[0].timestampUtc = parseZeekTimestamp(records[0].timestamp);
    const auto alerts = detector.detect(records);
    require(alerts.size() == 1 && alerts[0].firstSeen == records[1].timestamp &&
            alerts[0].lastSeen == records[0].timestamp &&
            alerts[0].firstSeenUtc == "2026-01-01T00:00:00.9Z" &&
            alerts[0].lastSeenUtc == "2026-01-01T00:00:01.9Z",
            "Out-of-order mixed formats must match at the inclusive window boundary");
    records[0].timestampUtc = parseZeekTimestamp("1767225601.900000001");
    require(detector.detect(records).empty(), "One nanosecond outside the window should not alert");

    require(detector.detect({
        event("2026-03-08T03:00:00-07:00", 443),
        event("2026-03-08T01:59:59-08:00", 80),
    }).size() == 1, "Spring DST offset transition should be one second");
    require(detector.detect({
        event("2026-11-01T01:00:00-08:00", 443),
        event("2026-11-01T01:59:59-07:00", 80),
    }).size() == 1, "Fall DST offset transition should be one second");
    require(detector.detect({
        event("2026-11-01T01:30:00-08:00", 443),
        event("2026-11-01T01:30:00-07:00", 80),
    }).empty(), "Repeated DST wall times with different offsets are an hour apart");

    const auto naiveAlerts = detector.detect({
        event("2026-03-08 02:00:00", 80), event("2026-03-08 02:00:01", 443),
    });
    require(naiveAlerts.size() == 1 && naiveAlerts[0].firstSeenUtc == "2026-03-08T02:00:00Z",
            "Naive CSV timestamps must not be adjusted by the host DST policy");
}

} // namespace

int main() {
    try {
        for (const auto timezone : {"UTC0", "PST8PDT,M3.2.0,M11.1.0", "JST-9"}) {
            if (::setenv("TZ", timezone, 1) != 0) throw std::runtime_error("Cannot set test timezone");
            ::tzset();
            checkParsing();
            checkDetection();
        }
    } catch (const std::exception& error) {
        std::cerr << "Timestamp test failed: " << error.what() << '\n';
        return 1;
    }
}
