#include "detector.h"

const char *alert_level_str(alert_level_t lvl)
{
    switch (lvl) {
        case ALERT_INFO:     return "INFO";
        case ALERT_LOW:      return "LOW";
        case ALERT_MEDIUM:   return "MEDIUM";
        case ALERT_HIGH:     return "HIGH";
        case ALERT_CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN";
}
