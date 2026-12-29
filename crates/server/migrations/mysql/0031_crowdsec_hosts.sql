-- Which host a CrowdSec machine is: CrowdSec names its machines itself. One machine is one host at most.
CREATE TABLE crowdsec_hosts (
    machine VARCHAR(128) PRIMARY KEY,
    host_id VARCHAR(36) NOT NULL,
    created_at BIGINT NOT NULL,
    created_by VARCHAR(255) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
