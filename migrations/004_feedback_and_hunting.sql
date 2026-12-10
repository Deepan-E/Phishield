-- Apply after 003 using a MySQL administrative account. Safe to retry.
USE phishield;

CREATE TABLE IF NOT EXISTS investigator_verdicts (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    investigation_id INT NOT NULL,
    verdict ENUM('phishing', 'legitimate', 'uncertain') NOT NULL,
    reasoning VARCHAR(2000) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_verdict_investigation (investigation_id, id),
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS hunt_indicators (
    investigation_id INT NOT NULL,
    indicator_type ENUM('sender_address', 'sender_domain', 'reply_domain', 'link_host', 'attachment_hash') NOT NULL,
    indicator_value VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    PRIMARY KEY (investigation_id, indicator_type, indicator_value),
    INDEX idx_hunt_lookup (indicator_type, indicator_value, investigation_id),
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;
