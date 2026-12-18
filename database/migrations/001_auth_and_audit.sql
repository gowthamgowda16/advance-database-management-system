-- =======================================================
-- BANK MANAGEMENT SYSTEM — MIGRATION 001
-- Description: Authentication (USER_AUTH) and System Audit Logging (AUDIT_LOG)
-- Target Database: BANK_DB (MySQL 8.0+)
-- Safe to rerun: Does NOT drop or overwrite existing tables.
-- =======================================================

USE BANK_DB;

-- -------------------------------------------------------
-- 1. USER_AUTH TABLE
-- Secure credentials and role-based access for Admins & Users
-- -------------------------------------------------------
CREATE TABLE IF NOT EXISTS USER_AUTH (
    auth_id INT AUTO_INCREMENT PRIMARY KEY,
    customer_id INT NULL,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user',
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    last_login DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    CONSTRAINT fk_user_auth_customer
        FOREIGN KEY (customer_id)
        REFERENCES customer(customer_id)
        ON DELETE SET NULL
        ON UPDATE CASCADE,

    CONSTRAINT chk_user_auth_role
        CHECK (role IN ('admin', 'user')),

    INDEX idx_user_auth_customer (customer_id),
    INDEX idx_user_auth_username (username),
    INDEX idx_user_auth_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------
-- 2. AUDIT_LOG TABLE
-- Tracks sensitive administrative actions and operations
-- -------------------------------------------------------
CREATE TABLE IF NOT EXISTS AUDIT_LOG (
    log_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    username VARCHAR(50) NULL,
    action_type VARCHAR(50) NOT NULL,
    affected_table VARCHAR(50) NULL,
    affected_id VARCHAR(50) NULL,
    description VARCHAR(255) NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'SUCCESS',
    ip_address VARCHAR(45) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    INDEX idx_audit_created (created_at),
    INDEX idx_audit_action (action_type),
    INDEX idx_audit_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

