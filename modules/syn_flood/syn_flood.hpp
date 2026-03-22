#pragma once

#include "../detector.hpp"

#include <cstdint>
#include <ctime>
#include <optional>
#include <unordered_map>

// Per-destination counters within a rolling time window.
// A SYN flood is detected when syn_count exceeds the threshold
// and ack_count/syn_count falls below the completion ratio.
struct SynFloodEntry {
    uint32_t syn_count    = 0;
    uint32_t synack_count = 0;
    uint32_t ack_count    = 0;
    time_t   window_start = 0;
};

struct EndpointKey {
    uint32_t ip;
    uint16_t port;

    bool operator==(const EndpointKey& o) const {
        return ip == o.ip && port == o.port;
    }
};

struct EndpointKeyHash {
    std::size_t operator()(const EndpointKey& k) const noexcept {
        return std::hash<uint64_t>{}(
            (static_cast<uint64_t>(k.ip) << 16) | k.port
        );
    }
};

class SynFloodDetector final : public IDetector {
public:
    SynFloodDetector() = default;

    void                  init(const DetectorConfig& cfg) override;
    std::optional<Alert>  feed(const TCPSegment& seg)     override;
    void                  tick()                          override;
    void                  reset()                         override;
    const char*           name()                    const override { return "syn_flood"; }

private:
    DetectorConfig cfg_;
    std::unordered_map<EndpointKey, SynFloodEntry, EndpointKeyHash> table_;

    std::optional<Alert> evaluate(const EndpointKey& key, const SynFloodEntry& entry) const;
    void expire_stale_entries();
};
