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

SHOW TABLES;