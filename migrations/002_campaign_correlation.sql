-- Run once (safe to re-run) as the MySQL administrator, not phishield_app.
USE phishield;

CREATE TABLE IF NOT EXISTS correlation_profiles (
    investigation_id INT PRIMARY KEY,
    fingerprint CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS investigation_indicators (
    investigation_id INT NOT NULL,
    indicator_type VARCHAR(20) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    indicator_value VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (investigation_id, indicator_type, indicator_value),
    INDEX idx_indicator_lookup (indicator_type, indicator_value, investigation_id),
    CHECK (indicator_type IN ('origin_domain', 'link_host')),
    FOREIGN KEY (investigation_id) REFERENCES correlation_profiles(investigation_id) ON DELETE CASCADE
) ENGINE=InnoDB;

SHOW TABLES;
