CREATE DATABASE IF NOT EXISTS phishield
CHARACTER SET utf8mb4;

USE phishield;

CREATE TABLE IF NOT EXISTS investigations (
    id INT AUTO_INCREMENT PRIMARY KEY,
    sender TEXT NOT NULL,
    subject TEXT NOT NULL,
    risk_score INT NOT NULL,
    risk_level VARCHAR(20) NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'Pending',
    notes TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CHECK (risk_score BETWEEN 0 AND 100),
    CHECK (risk_level IN ('Low', 'Medium', 'High'))
) ENGINE=InnoDB;


CREATE TABLE IF NOT EXISTS findings (
    id INT AUTO_INCREMENT PRIMARY KEY,
    investigation_id INT NOT NULL,
    category VARCHAR(50) NOT NULL,
    reason TEXT NOT NULL,
    weight INT NOT NULL,

    CHECK (weight BETWEEN 0 AND 100),

    FOREIGN KEY (investigation_id)
        REFERENCES investigations(id)
        ON DELETE CASCADE
) ENGINE=InnoDB;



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


CREATE TABLE IF NOT EXISTS gmail_imports (
    message_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    investigation_id INT NOT NULL UNIQUE,
    imported_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS gmail_response_events (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    message_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    message_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    action VARCHAR(12) NOT NULL,
    outcome VARCHAR(12) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_response_action CHECK (action IN ('import','archive','restore')),
    CONSTRAINT chk_response_outcome CHECK (outcome IN ('tracked','pending','succeeded','failed','skipped')),
    INDEX idx_response_history (message_key, id),
    FOREIGN KEY (message_key) REFERENCES gmail_imports(message_key) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Shared mailbox registry. Provider names are data for fresh installations.
CREATE TABLE IF NOT EXISTS mailbox_accounts (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    external_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    address VARCHAR(320) NOT NULL,
    checkpoint TEXT NULL,
    connected TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY mailbox_identity (provider,external_key)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS mailbox_imports (
    mailbox_id INT UNSIGNED NOT NULL,
    message_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    gmail_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    investigation_id INT NOT NULL,
    imported_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (mailbox_id,message_key),
    INDEX (gmail_key),
    FOREIGN KEY (mailbox_id) REFERENCES mailbox_accounts(id),
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS mailbox_content (
    fingerprint CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    investigation_id INT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;
