-- Development and test databases (compose.yaml, CI). Not for production.
CREATE DATABASE IF NOT EXISTS keystead_test CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE IF NOT EXISTS keystead_scratch CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
GRANT ALL PRIVILEGES ON keystead_test.* TO 'keystead'@'%';
GRANT ALL PRIVILEGES ON keystead_scratch.* TO 'keystead'@'%';
