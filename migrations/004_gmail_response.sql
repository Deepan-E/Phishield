-- V3.2: add account-bound message references and an append-only response log.
-- Run after 003_gmail_imports.sql using the MySQL administrator.
USE phishield;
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
SHOW TABLES;
