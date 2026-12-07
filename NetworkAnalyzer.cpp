
#include "NetworkAnalyzer.h"
#include "ProtocolUtils.h"

#include <iostream>
#include <utility>

namespace {

void addToGraph(Graph& graph, const NetworkConnection& connection) {
    graph.addNode(connection.sourceIP);
    graph.addNode(connection.destinationIP);
    if (connection.sourceIP != connection.destinationIP) {
        graph.addEdge(connection.sourceIP, connection.destinationIP);
    }
}

} // namespace

void NetworkAnalyzer::addConnection(const NetworkConnection& connection) {
    appendConnection(connection);
}

void NetworkAnalyzer::appendConnection(NetworkConnection connection) {
    connection.protocol = normalizeProtocol(std::move(connection.protocol));
    connections.push_back(std::move(connection));
    addToGraph(communicationGraph, connections.back());
}

void NetworkAnalyzer::addConnections(std::vector<NetworkConnection> records) {
    if (connections.empty()) {
        Graph graph;
        for (auto& record : records) {
            record.protocol = normalizeProtocol(std::move(record.protocol));
            addToGraph(graph, record);
        }
        communicationGraph = std::move(graph);
        connections = std::move(records);
        return;
    }
    for (auto& record : records) {
        appendConnection(std::move(record));
    }
}

void NetworkAnalyzer::printConnections() const {
    for (const auto& connection : connections) {
        std::cout
            << connection.timestamp << " | "
            << connection.sourceIP << ":"
            << connection.sourcePort << " -> "
            << connection.destinationIP << ":"
            << connection.destinationPort << " | "
            << connection.protocol << " | "
            << connection.bytesTransferred
            << " bytes\n";
    }
}

void NetworkAnalyzer::printNetworkGraph() const {
    communicationGraph.printGraph();
}

std::size_t NetworkAnalyzer::connectionCount() const {
    return connections.size();
}



std::uint64_t NetworkAnalyzer::totalBytes() const {
    std::uint64_t total = 0;

    for (const auto& connection : connections) {
        total += connection.bytesTransferred;
    }

    return total;
}

std::map<std::string, std::size_t>
NetworkAnalyzer::protocolCounts() const {
    std::map<std::string, std::size_t> counts;

    for (const auto& connection : connections) {
        ++counts[connection.protocol];
    }

    return counts;
}

std::map<std::string, std::size_t>
NetworkAnalyzer::sourceIPCounts() const {
    std::map<std::string, std::size_t> counts;

    for (const auto& connection : connections) {
        ++counts[connection.sourceIP];
    }

    return counts;
}

std::map<std::uint16_t, std::size_t>
NetworkAnalyzer::destinationPortCounts() const {
    std::map<std::uint16_t, std::size_t> counts;

    for (const auto& connection : connections) {
        ++counts[connection.destinationPort];
    }

    return counts;
}


const std::vector<NetworkConnection>&
NetworkAnalyzer::getConnections() const {
    return connections;
}
