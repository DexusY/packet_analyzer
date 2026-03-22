#pragma once

#include "../src/parser.hpp"
#include <cstdint>
#include <string>

enum class AlertLevel {
    Info,
    Low,
    Medium,
    High,
    Critical
};

inline const char* alert_level_str(AlertLevel lvl) {
    switch (lvl) {
        case AlertLevel::Info:     return "INFO";
        case AlertLevel::Low:      return "LOW";
        case AlertLevel::Medium:   return "MEDIUM";
        case AlertLevel::High:     return "HIGH";
        case AlertLevel::Critical: return "CRITICAL";
    }
    return "UNKNOWN";
}

struct Alert {
    AlertLevel  level;
    std::string module;
    std::string description;
    uint32_t    src_ip;
    uint32_t    dst_ip;
    uint16_t    dst_port;
};

struct DetectorConfig {
    bool     enabled          = true;
    uint32_t threshold        = 200;
    uint32_t window_seconds   = 1;
    float    completion_ratio = 0.2f;
    uint32_t ban_duration     = 300;    // seconds, 0 = alert only
};

// Interface every detection module must implement.
// main.cpp holds a list of these and calls feed() for every TCP segment.
class IDetector {
public:
    virtual ~IDetector() = default;

    virtual void init(const DetectorConfig& cfg) = 0;

    // Must be fast — called on every packet, no blocking I/O.
    virtual std::optional<Alert> feed(const TCPSegment& seg) = 0;

    // Called periodically to expire stale time-window state.
    virtual void tick() = 0;

    virtual void reset() = 0;

    virtual const char* name() const = 0;
};
