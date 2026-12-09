USE phishield;
CREATE TABLE IF NOT EXISTS gmail_imports (
    message_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    investigation_id INT NOT NULL UNIQUE,
    imported_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;
SHOW TABLES;
