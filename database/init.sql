-- =============================================================
--  tcpwatch — MySQL 8.0 schema
-- =============================================================

-- Every detector module registers its attack type here.
-- Populated by the sensor on first connection.
CREATE TABLE IF NOT EXISTS attack_types (
    id          INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    name        VARCHAR(64)     NOT NULL UNIQUE,
    category    VARCHAR(32)     NOT NULL DEFAULT 'unknown',  -- scan, flood, injection, hijack
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Per-detector thresholds and toggle.
-- Replaces conf/thresholds.conf — single source of truth for both
-- the C sensor and the FastAPI backend.
CREATE TABLE IF NOT EXISTS attack_config (
    attack_type_id      INT UNSIGNED    NOT NULL,
    is_enabled          TINYINT(1)      NOT NULL DEFAULT 1,
    threshold           INT UNSIGNED    NOT NULL,
    window_seconds      INT UNSIGNED    NOT NULL,
    completion_ratio    DECIMAL(5,4)    NOT NULL DEFAULT 0.0000,
    ban_duration_seconds INT UNSIGNED   NOT NULL DEFAULT 0,

    PRIMARY KEY (attack_type_id),
    FOREIGN KEY (attack_type_id) REFERENCES attack_types(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Per-source-IP intelligence profile.
-- One row per unique (source_ip, attack_type_id) pair.
CREATE TABLE IF NOT EXISTS attacker_profiles (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    source_ip       VARCHAR(45)     NOT NULL,           -- IPv4 or future IPv6
    attack_type_id  INT UNSIGNED    NOT NULL,
    os_guess        VARCHAR(32)     NOT NULL DEFAULT 'Unknown',
    ip_class        VARCHAR(32)     NOT NULL DEFAULT 'unknown',
    rdns            VARCHAR(255)    NOT NULL DEFAULT '',
    first_seen      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen       DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    alert_count     INT UNSIGNED    NOT NULL DEFAULT 1,
    packet_count    BIGINT UNSIGNED NOT NULL DEFAULT 0,

    PRIMARY KEY (id),
    UNIQUE KEY uq_ip_attack (source_ip, attack_type_id),
    INDEX idx_source_ip (source_ip),
    INDEX idx_last_seen (last_seen),
    FOREIGN KEY (attack_type_id) REFERENCES attack_types(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Individual alert events — the core time-series data.
-- Partitioned by month for fast range queries and easy purging.
CREATE TABLE IF NOT EXISTS attack_events (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    attacker_profile_id BIGINT UNSIGNED NOT NULL,
    alert_level         TINYINT UNSIGNED NOT NULL DEFAULT 0,  -- 0=INFO..4=CRITICAL
    dst_ip              VARCHAR(45)     NOT NULL,
    dst_port            SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    description         VARCHAR(512)    NOT NULL DEFAULT '',
    details             JSON            DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (id),
    INDEX idx_profile   (attacker_profile_id),
    INDEX idx_created   (created_at),
    INDEX idx_level     (alert_level),
    FOREIGN KEY (attacker_profile_id) REFERENCES attacker_profiles(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------
--  Production-readiness additions
-- ---------------------------------------------------------------

-- Sensor session log — tracks when the sensor starts/stops.
-- Essential for uptime monitoring and gap analysis from the FastAPI dashboard.
CREATE TABLE IF NOT EXISTS sensor_sessions (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    sensor_host     VARCHAR(255)    NOT NULL DEFAULT '',
    interface_name  VARCHAR(32)     NOT NULL,
    worker_count    SMALLINT UNSIGNED NOT NULL DEFAULT 4,
    started_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    stopped_at      DATETIME        DEFAULT NULL,
    total_frames    BIGINT UNSIGNED NOT NULL DEFAULT 0,
    dropped_frames  BIGINT UNSIGNED NOT NULL DEFAULT 0,
    total_alerts    BIGINT UNSIGNED NOT NULL DEFAULT 0,

    PRIMARY KEY (id),
    INDEX idx_started (started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Ban list — prepared for the future response layer (Phase 4).
-- The FastAPI backend can also manage bans through this table.
CREATE TABLE IF NOT EXISTS ban_list (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    source_ip       VARCHAR(45)     NOT NULL,
    reason          VARCHAR(255)    NOT NULL DEFAULT '',
    attack_type_id  INT UNSIGNED    DEFAULT NULL,
    banned_at       DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at      DATETIME        NOT NULL,
    is_active       TINYINT(1)      NOT NULL DEFAULT 1,
    created_by      VARCHAR(64)     NOT NULL DEFAULT 'sensor', -- 'sensor' or 'api'

    PRIMARY KEY (id),
    INDEX idx_active_ip (is_active, source_ip),
    INDEX idx_expires   (expires_at),
    FOREIGN KEY (attack_type_id) REFERENCES attack_types(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
