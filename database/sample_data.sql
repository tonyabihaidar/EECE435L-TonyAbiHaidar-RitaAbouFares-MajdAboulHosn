-- Sample data for the combined schema (illustrative; every account uses the password 'SamplePassw0rd!2026').
-- Load order respects the foreign keys: users -> sessions/assets -> incidents -> notes; logs reference users; vulnerabilities reference assets; notifications and playbooks reference users.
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

-- Services 7-9 (Majd Aboul Hosn)
INSERT INTO vulnerabilities (id, title, description, cve_id, cvss_score, severity, asset_id, discovery_source, status, created_at, resolved_at) VALUES
  (1, 'OpenSSL buffer over-read', 'Heap over-read in the TLS stack of DB-Server-01', 'CVE-2024-5535', 9.1, 'Critical', 1, 'Nessus scan', 'In Progress', '2026-10-09T10:00:00.000000Z', NULL),
  (2, 'Outdated Apache httpd', 'Web-Server-01 runs a release with known request-smuggling flaws', 'CVE-2024-38476', 8.1, 'High', 2, 'Internal audit', 'Under Investigation', '2026-10-10T10:00:00.000000Z', NULL),
  (3, 'SMBv1 enabled', 'Legacy SMBv1 still enabled on a workstation', 'CVE-2017-0144', 7.5, 'High', 3, 'Qualys scan', 'Resolved', '2026-10-05T10:00:00.000000Z', '2026-10-08T10:00:00.000000Z'),
  (4, 'Weak cipher suites', 'Switch management accepts weak ciphers', 'CVE-2016-2183', 5.3, 'Medium', 5, 'Nessus scan', 'Open', '2026-10-14T10:00:00.000000Z', NULL),
  (5, 'Unsupported OS', 'Legacy-App-Old runs an unsupported Windows Server', 'CVE-2020-1472', 10.0, 'Critical', 6, 'Penetration test', 'Closed', '2026-10-01T10:00:00.000000Z', '2026-10-03T10:00:00.000000Z');

INSERT INTO notification_events (event_id, payload, recipient_count, received_at) VALUES
  ('00000000-0000-0000-0000-0000e7e17000', '{"kind": "INCIDENT_ASSIGNED", "resource_id": 1}', 1, '2026-10-10T10:30:00.000000Z');

INSERT INTO notifications (id, user_id, title, message, notification_type, severity, status, created_at, read_at, event_id) VALUES
  (1, 2, 'New incident assigned', 'Incident 1 (Phishing email reported) was assigned to you.', 'Incident Assignment', 'High', 'Read', '2026-10-10T10:30:00.000000Z', '2026-10-10T10:45:00.000000Z', '00000000-0000-0000-0000-0000e7e17000'),
  (2, 1, 'Critical vulnerability', 'CVE-2024-5535 found on DB-Server-01.', 'Vulnerability Alert', 'Critical', 'Unread', '2026-10-09T12:00:00.000000Z', NULL, NULL),
  (3, 2, 'Threat indicator added', 'A new Critical domain indicator was added.', 'Threat Alert', 'Critical', 'Unread', '2026-10-10T08:05:00.000000Z', NULL, NULL),
  (4, 5, 'Welcome', 'Your account was created.', 'System Notification', 'Low', 'Read', '2026-10-02T11:00:00.000000Z', '2026-10-02T11:30:00.000000Z', NULL),
  (5, 1, 'Security alert', 'Repeated failed logins detected.', 'Security Alert', 'High', 'Unread', '2026-10-15T09:03:00.000000Z', NULL, NULL),
  (6, 3, 'Incident assigned', 'Incident 2 (Malware on HR laptop) was assigned to you.', 'Incident Assignment', 'Critical', 'Unread', '2026-10-08T09:30:00.000000Z', NULL, NULL);

INSERT INTO playbooks (id, name, description, incident_category, severity, created_by, created_at, deleted_at) VALUES
  (1, 'Phishing response', 'Standard response to a reported phishing e-mail', 'Phishing', 'High', 1, '2026-10-02T12:00:00.000000Z', NULL),
  (2, 'Malware containment', 'Isolate, analyse and clean an infected host', 'Malware', 'Critical', 1, '2026-10-02T12:30:00.000000Z', NULL),
  (3, 'Access-abuse review', 'Review unauthorized login attempts', 'Unauthorized Access', 'High', 1, '2026-10-03T09:00:00.000000Z', NULL);

INSERT INTO response_actions (id, playbook_id, action_description, step_number, status, assigned_user_id, completed_at, created_at, revision) VALUES
  (1, 1, 'Isolate the affected mailbox', 1, 'Completed', 2, '2026-10-10T12:00:00.000000Z', '2026-10-02T12:05:00.000000Z', 1),
  (2, 1, 'Reset the user password', 2, 'In Progress', 2, NULL, '2026-10-02T12:06:00.000000Z', 1),
  (3, 1, 'Block the sender domain', 3, 'Pending', NULL, NULL, '2026-10-02T12:07:00.000000Z', 0),
  (4, 2, 'Disconnect the host from the network', 1, 'Completed', 3, '2026-10-08T10:30:00.000000Z', '2026-10-02T12:35:00.000000Z', 1),
  (5, 2, 'Run a full antivirus scan', 2, 'Pending', 3, NULL, '2026-10-02T12:36:00.000000Z', 0);

INSERT INTO response_action_history (id, action_id, status, assigned_user_id, completed_at, changed_by, changed_at) VALUES
  (1, 1, 'Pending', NULL, NULL, 1, '2026-10-02T12:05:00.000000Z'),
  (2, 1, 'In Progress', 2, NULL, 2, '2026-10-10T11:30:00.000000Z'),
  (3, 1, 'Completed', 2, '2026-10-10T12:00:00.000000Z', 2, '2026-10-10T12:00:00.000000Z'),
  (4, 2, 'In Progress', 2, NULL, 2, '2026-10-10T12:10:00.000000Z'),
  (5, 4, 'Completed', 3, '2026-10-08T10:30:00.000000Z', 3, '2026-10-08T10:30:00.000000Z');

INSERT INTO logs (id, user_id, action, description, timestamp, severity, related_service, event_id) VALUES
  (11, 1, 'VULNERABILITY_CREATED', 'Created vulnerability 1', '2026-10-09T09:00:00.000000Z', 'Information', 'vulnerabilities', '00000000-0000-0000-0000-00005eed000b'),
  (12, 2, 'VULNERABILITY_UPDATED', 'Updated vulnerability 3: status', '2026-10-08T11:00:00.000000Z', 'Information', 'vulnerabilities', '00000000-0000-0000-0000-00005eed000c'),
  (13, 1, 'NOTIFICATION_CREATED', 'Created notification 2', '2026-10-09T12:00:00.000000Z', 'Information', 'notifications', '00000000-0000-0000-0000-00005eed000d'),
  (14, 2, 'NOTIFICATION_READ', 'Marked notification 1 as read', '2026-10-10T10:45:00.000000Z', 'Information', 'notifications', '00000000-0000-0000-0000-00005eed000e'),
  (15, 1, 'PLAYBOOK_CREATED', 'Created playbook 1', '2026-10-02T12:00:00.000000Z', 'Information', 'playbooks', '00000000-0000-0000-0000-00005eed000f'),
  (16, 2, 'PLAYBOOK_ACTION_UPDATED', 'Updated action 1 in playbook 1', '2026-10-10T12:00:00.000000Z', 'Information', 'playbooks', '00000000-0000-0000-0000-00005eed0010');
