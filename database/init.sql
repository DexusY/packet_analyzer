-- every module indicate each type of attack that is handled
CREATE TABLE IF NOT EXISTS attacks_types (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE
);

-- store threshold for each attack type, and whether it's enabled or not
CREATE TABLE IF NOT EXISTS attacks_config (
    attack_type_id INT PRIMARY KEY,         
    is_enabled BOOLEAN DEFAULT TRUE,
    threshold INT NOT NULL,
    window_seconds INT NOT NULL,
    completion_ratio DECIMAL(3,2) NOT NULL,
    ban_duration_seconds INT NOT NULL,
    
    FOREIGN KEY (attack_type_id) REFERENCES attack_types(id) ON DELETE CASCADE
);

-- general info about intruder
CREATE TABLE IF NOT EXISTS attackers_profile (
    id SERIAL PRIMARY KEY,
    source_ip INET NOT NULL,
    dns_query VARCHAR(255) NOT NULL,
    attack_type_id INT NOT NULL,
    first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    attack_count INT NOT NULL DEFAULT 1,
    
    FOREIGN KEY (attack_type_id) REFERENCES attack_types(id) ON DELETE CASCADE
)

-- info about attacks itself, for example graph analyzer, or forensics, etc.
CREATE TABLE IF NOT EXISTS attack_events (
    id SERIAL PRIMARY KEY,
    attacker_profile_id INT NOT NULL,
    port INT NOT NULL,
    timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    details JSONB,
    
    FOREIGN KEY (attacker_profile_id) REFERENCES attackers_profile(id) ON DELETE CASCADE
);