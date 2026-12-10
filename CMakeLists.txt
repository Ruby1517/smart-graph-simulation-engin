
cmake_minimum_required(VERSION 3.16)

project(SmartGraphSimulationEngine
    VERSION 1.0
    LANGUAGES CXX
)

# Use C++17
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

# Shared project code
add_library(graph_core
    Graph.cpp
    NetworkAnalyzer.cpp
    TrafficCSVReader.cpp
    Timestamp.cpp
    PortScanDetector.cpp
    ZeekLogReader.cpp
    DnsReader.cpp
    DnsAnalysis.cpp
    ZeekTsv.cpp
    HttpReader.cpp
    HttpAnalysis.cpp
    CorrelationEngine.cpp
    CorrelationReport.cpp
    TlsReader.cpp
    TlsAnalysis.cpp
    TlsReport.cpp
    GeoAnalyzer.cpp
    InvestigationReport.cpp
    InvestigationReportJSON.cpp
    InvestigationRunner.cpp
    EvidenceHasher.cpp
    EvidenceSnapshot.cpp
)

target_include_directories(graph_core
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
)

target_include_directories(graph_core SYSTEM
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)

target_link_libraries(graph_core
    PRIVATE OpenSSL::Crypto
)

# Compiler warnings
if(MSVC)
    target_compile_options(graph_core PRIVATE /W4)
else()
    target_compile_options(graph_core PRIVATE
        -Wall -Wextra -pedantic
    )
endif()

# Main application
add_executable(graph main.cpp)

target_link_libraries(graph
    PRIVATE graph_core
)

target_compile_definitions(graph PRIVATE GRAPH_VERSION="${PROJECT_VERSION}")
install(TARGETS graph RUNTIME DESTINATION bin)

add_executable(traffic_benchmark EXCLUDE_FROM_ALL benchmarks/traffic_benchmark.cpp)
target_link_libraries(traffic_benchmark PRIVATE graph_core)

add_executable(correlation_benchmark EXCLUDE_FROM_ALL benchmarks/correlation_benchmark.cpp)
target_link_libraries(correlation_benchmark PRIVATE graph_core)

add_executable(tls_benchmark EXCLUDE_FROM_ALL benchmarks/tls_benchmark.cpp)
target_link_libraries(tls_benchmark PRIVATE graph_core)

# Enable automated testing
include(CTest)

if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)

    add_test(
        NAME GraphCLI
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.py"
                $<TARGET_FILE:graph> ${PROJECT_VERSION}
    )

    add_executable(test_port_scan
        tests/test_port_scan.cpp
    )

    target_link_libraries(test_port_scan
        PRIVATE graph_core
    )

    add_test(
        NAME PortScanDetection
        COMMAND test_port_scan
    )

    add_executable(test_port_scan_regression tests/test_port_scan_regression.cpp)
    target_link_libraries(test_port_scan_regression PRIVATE graph_core)
    add_test(NAME PortScanRegression COMMAND test_port_scan_regression)

    add_executable(test_dns tests/test_dns.cpp)
    target_link_libraries(test_dns PRIVATE graph_core)
    add_test(NAME DNSAnalysis COMMAND test_dns "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/dns")

    add_executable(test_http tests/test_http.cpp)
    target_link_libraries(test_http PRIVATE graph_core)
    add_test(NAME HTTPAnalysis COMMAND test_http "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/http")

    add_executable(test_correlation tests/test_correlation.cpp)
    target_link_libraries(test_correlation PRIVATE graph_core)
    add_test(NAME EvidenceCorrelation COMMAND test_correlation)

    add_executable(test_tls tests/test_tls.cpp)
    target_link_libraries(test_tls PRIVATE graph_core)
    add_test(NAME TLSForensics COMMAND test_tls "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/tls")

    add_executable(test_timestamp tests/test_timestamp.cpp)
    target_link_libraries(test_timestamp PRIVATE graph_core)
    add_test(NAME TimestampValidation COMMAND test_timestamp)

    add_executable(test_csv_reader
        tests/test_csv_reader.cpp
    )

    target_link_libraries(test_csv_reader
        PRIVATE graph_core
    )

    add_test(
        NAME CSVReaderValidation
        COMMAND test_csv_reader
    )

    add_executable(test_geo_analyzer
        tests/test_geo_analyzer.cpp
    )

    target_link_libraries(test_geo_analyzer
        PRIVATE graph_core
    )

    add_test(
        NAME GeoAnalyzerValidation
        COMMAND test_geo_analyzer
    )

    add_executable(test_investigation_report
        tests/test_investigation_report.cpp
    )

    target_link_libraries(test_investigation_report
        PRIVATE graph_core
    )

    add_test(
        NAME InvestigationReportValidation
        COMMAND test_investigation_report
    )

    add_executable(test_investigation_report_json
        tests/test_investigation_report_json.cpp
    )

    target_link_libraries(test_investigation_report_json PRIVATE graph_core)
    target_include_directories(test_investigation_report_json SYSTEM
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party
    )

    add_test(
        NAME InvestigationReportJSONValidation
        COMMAND test_investigation_report_json
    )

    add_executable(test_evidence_hasher
        tests/test_evidence_hasher.cpp
    )

    target_link_libraries(test_evidence_hasher
        PRIVATE graph_core
    )

    add_test(
        NAME EvidenceHasherValidation
        COMMAND test_evidence_hasher
    )

    add_executable(test_evidence_snapshot
        tests/test_evidence_snapshot.cpp
    )

    target_link_libraries(test_evidence_snapshot
        PRIVATE graph_core
    )

    add_test(
        NAME EvidenceSnapshotValidation
        COMMAND test_evidence_snapshot
    )
endif()
