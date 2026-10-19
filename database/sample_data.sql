-- Sample data for the combined schema (illustrative; every account uses the password 'SamplePassw0rd!2026').
-- Load order respects the foreign keys: users -> sessions/assets -> incidents -> notes; logs reference users.
PRAGMA foreign_keys = ON;

INSERT INTO users (id, full_name, username, email, password_hash, department, role, account_status, created_at, last_login_at) VALUES
  (1, 'Alice Admin', 'alice.admin', 'alice.admin@example.com', 'scrypt:32768:8:1$QaUQ29a8UJrYtjHU$7dbd542d40b21694960add0c639ac31bce9d85512ef77eb0c9001dad10e61fd884da8eb3b419c49f2c8797b380c4e80b6c38167f0bcf8c1f22f593f35e6ca920', 'IT', 'Administrator', 'Active', '2026-10-01T10:00:00.000Z', '2026-10-15T10:00:00.000Z'),
  (2, 'Sam Analyst', 'sam.analyst', 'sam.analyst@example.com', 'scrypt:32768:8:1$QaUQ29a8UJrYtjHU$7dbd542d40b21694960add0c639ac31bce9d85512ef77eb0c9001dad10e61fd884da8eb3b419c49f2c8797b380c4e80b6c38167f0bcf8c1f22f593f35e6ca920', 'Security', 'Security Analyst', 'Active', '2026-10-01T10:05:00.000Z', '2026-10-15T09:00:00.000Z'),
  (3, 'Nadia Analyst', 'nadia.analyst', 'nadia.analyst@example.com', 'scrypt:32768:8:1$QaUQ29a8UJrYtjHU$7dbd542d40b21694960add0c639ac31bce9d85512ef77eb0c9001dad10e61fd884da8eb3b419c49f2c8797b380c4e80b6c38167f0bcf8c1f22f593f35e6ca920', 'Security', 'Security Analyst', 'Active', '2026-10-01T10:06:00.000Z', '2026-10-14T10:00:00.000Z'),
  (4, 'Omar Auditor', 'omar.auditor', 'omar.auditor@example.com', 'scrypt:32768:8:1$QaUQ29a8UJrYtjHU$7dbd542d40b21694960add0c639ac31bce9d85512ef77eb0c9001dad10e61fd884da8eb3b419c49f2c8797b380c4e80b6c38167f0bcf8c1f22f593f35e6ca920', 'Compliance', 'Auditor', 'Active', '2026-10-02T10:00:00.000Z', '2026-10-13T10:00:00.000Z'),
  (5, 'Rima Employee', 'rima.employee', 'rima.employee@example.com', 'scrypt:32768:8:1$QaUQ29a8UJrYtjHU$7dbd542d40b21694960add0c639ac31bce9d85512ef77eb0c9001dad10e61fd884da8eb3b419c49f2c8797b380c4e80b6c38167f0bcf8c1f22f593f35e6ca920', 'Finance', 'Regular User', 'Active', '2026-10-02T11:00:00.000Z', '2026-10-15T08:30:00.000Z'),
  (6, 'Karim Employee', 'karim.employee', 'karim.employee@example.com', 'scrypt:32768:8:1$QaUQ29a8UJrYtjHU$7dbd542d40b21694960add0c639ac31bce9d85512ef77eb0c9001dad10e61fd884da8eb3b419c49f2c8797b380c4e80b6c38167f0bcf8c1f22f593f35e6ca920', 'HR', 'Regular User', 'Active', '2026-10-03T10:00:00.000Z', '2026-10-12T10:00:00.000Z'),
  (7, 'Lina Contractor', 'lina.contractor', 'lina.contractor@example.com', 'scrypt:32768:8:1$QaUQ29a8UJrYtjHU$7dbd542d40b21694960add0c639ac31bce9d85512ef77eb0c9001dad10e61fd884da8eb3b419c49f2c8797b380c4e80b6c38167f0bcf8c1f22f593f35e6ca920', 'IT', 'Regular User', 'Suspended', '2026-10-03T12:00:00.000Z', NULL);

INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES
  (1, 1, 'a05c8cbc7d1218a5e5d70ef6153c47e95737746a8224f46e259866d3f0bb82ce', '2026-10-15T18:00:00.000Z', '2026-10-15T10:00:00.000Z'),
  (2, 5, '222b8e70db9cd64dc643190e521bcc2dfe1e162717a91350af676914cd0cb03b', '2026-10-15T16:30:00.000Z', '2026-10-15T08:30:00.000Z');

INSERT INTO assets (id, name, asset_type, ip_address, operating_system, department, owner_id, location, criticality, status) VALUES
  (1, 'DB-Server-01', 'Database', '10.0.0.10', 'Ubuntu 22.04', 'IT', 1, 'Beirut DC', 'Critical', 'Active'),
  (2, 'Web-Server-01', 'Server', '10.0.0.20', 'Debian 12', 'IT', 1, 'Beirut DC', 'High', 'Active'),
  (3, 'HR-Laptop-07', 'Workstation', '10.0.5.17', 'Windows 11', 'HR', 6, 'HQ floor 2', 'Medium', 'Active'),
  (4, 'FIN-Laptop-02', 'Workstation', '10.0.5.31', 'Windows 11', 'Finance', 5, 'HQ floor 3', 'Medium', 'Under Maintenance'),
  (5, 'Core-Switch-A', 'Network Device', '10.0.0.1', 'Cisco IOS', 'IT', 1, 'Beirut DC', 'High', 'Active'),
  (6, 'Legacy-App-Old', 'Application', '10.0.9.9', 'Windows Server 2012', 'IT', 1, 'Archive', 'Low', 'Inactive');

INSERT INTO incidents (id, title, description, category, severity, reporter_id, asset_id, assigned_analyst_id, status, created_at, resolved_at) VALUES
  (1, 'Phishing email reported', 'Finance employee clicked a suspicious link', 'Phishing', 'High', 5, 4, 2, 'Under Investigation', '2026-10-10T10:00:00.000Z', NULL),
  (2, 'Malware on HR laptop', 'Antivirus flagged a trojan on HR-Laptop-07', 'Malware', 'Critical', 6, 3, 3, 'Mitigated', '2026-10-08T10:00:00.000Z', NULL),
  (3, 'Unauthorized DB login attempts', 'Repeated failed logins against DB-Server-01', 'Unauthorized Access', 'High', 1, 1, 2, 'Resolved', '2026-10-05T10:00:00.000Z', '2026-10-07T10:00:00.000Z'),
  (4, 'Old ticket: lost badge', 'Physical access card lost', 'Physical', 'Low', 6, 6, 3, 'Closed', '2026-10-01T09:00:00.000Z', '2026-10-02T10:00:00.000Z'),
  (5, 'Suspicious outbound traffic', 'Unusual traffic from Web-Server-01', 'Network', 'Medium', 1, 2, NULL, 'Open', '2026-10-14T10:00:00.000Z', NULL),
  (6, 'Ransomware note found', 'Ransom message on a shared drive', 'Malware', 'Critical', 5, 4, 2, 'Under Investigation', '2026-10-15T07:45:00.000Z', NULL);

INSERT INTO investigation_notes (id, incident_id, analyst_id, content, created_at) VALUES
  (1, 1, 2, 'Header analysis shows a spoofed sender domain.', '2026-10-10T11:00:00.000Z'),
  (2, 1, 2, 'Mailbox purged; user password reset requested.', '2026-10-10T13:00:00.000Z'),
  (3, 2, 3, 'Device isolated from the network.', '2026-10-08T10:30:00.000Z'),
  (4, 3, 2, 'Source IP blocked on the firewall.', '2026-10-06T10:00:00.000Z'),
  (5, 6, 2, 'Scoping affected shares.', '2026-10-15T08:15:00.000Z');

INSERT INTO threats (id, threat_type, threat_value, description, severity, source, date_added) VALUES
  (1, 'IP Address', '203.0.113.45', 'Known command-and-control server', 'High', 'Internal SOC', '2026-10-09T10:00:00.000Z'),
  (2, 'Domain', 'malicious-login.example', 'Phishing kit hosting', 'Critical', 'Threat feed', '2026-10-10T10:00:00.000Z'),
  (3, 'File Hash', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'Dropper sample hash (benign lab value)', 'Medium', 'Sandbox', '2026-10-08T10:00:00.000Z'),
  (4, 'Malware Signature', 'Trojan.Generic.KD.1234', 'Antivirus signature name', 'High', 'AV vendor', '2026-10-08T12:00:00.000Z'),
  (5, 'Other Indicators', 'User-Agent: EvilBot/1.0', 'Scanner user agent seen in logs', 'Low', 'Web logs', '2026-10-12T10:00:00.000Z'),
  (6, 'IP Address', '198.51.100.7', 'Port scanner', 'Medium', 'Firewall', '2026-10-13T10:00:00.000Z');

INSERT INTO logs (id, user_id, action, description, timestamp, severity, related_service, event_id) VALUES
  (1, 1, 'USER_CREATED', 'Bootstrap administrator created: resource 1', '2026-10-01T10:00:00.000000Z', 'Information', 'users', '00000000-0000-0000-0000-00005eed0001'),
  (2, 1, 'LOGIN_SUCCESS', 'User logged in', '2026-10-15T09:00:00.000000Z', 'Information', 'users', '00000000-0000-0000-0000-00005eed0002'),
  (3, NULL, 'LOGIN_FAILURE', 'Login failed for an unknown account', '2026-10-15T09:02:00.000000Z', 'Warning', 'users', '00000000-0000-0000-0000-00005eed0003'),
  (4, 1, 'ROLE_CHANGED', 'Role changed for resource 3: Regular User -> Security Analyst', '2026-10-01T10:07:00.000000Z', 'Warning', 'users', '00000000-0000-0000-0000-00005eed0004'),
  (5, 1, 'ASSET_CREATED', 'Asset created: resource 1', '2026-10-02T10:00:00.000000Z', 'Information', 'assets', '00000000-0000-0000-0000-00005eed0005'),
  (6, 5, 'INCIDENT_CREATED', 'Incident created: resource 1', '2026-10-10T10:00:00.000000Z', 'Information', 'incidents', '00000000-0000-0000-0000-00005eed0006'),
  (7, 2, 'INCIDENT_STATUS_CHANGED', 'Incident 1 moved to Under Investigation', '2026-10-10T10:30:00.000000Z', 'Information', 'incidents', '00000000-0000-0000-0000-00005eed0007'),
  (8, 4, 'ACCESS_DENIED', 'Auditor attempted to create an asset', '2026-10-11T14:00:00.000000Z', 'Warning', 'assets', '00000000-0000-0000-0000-00005eed0008'),
  (9, 1, 'THREAT_CREATED', 'Threat indicator created: resource 2', '2026-10-10T08:00:00.000000Z', 'Information', 'threats', '00000000-0000-0000-0000-00005eed0009'),
  (10, 1, 'USER_UPDATED', 'Account status changed for resource 7 to Suspended', '2026-10-12T16:00:00.000000Z', 'Warning', 'users', '00000000-0000-0000-0000-00005eed000a');
