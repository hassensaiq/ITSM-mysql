# NetTrack Post-Launch Week 1 Operational Review

Use this checklist at the end of Week 1 to verify reliability, security, backups, and user satisfaction.

## 1. Uptime & Monitoring Health
- [ ] Confirm `GET http://localhost:8008/health` returns `200 {"status": "ok"}`.
- [ ] Verify Zabbix webhook media type is delivering alerts to `POST /api/webhooks/zabbix` (check `ticket_external_events` for `PROBLEM` and auto-`RESOLVED` records).
- [ ] Confirm endpoint WebSocket agents are connecting cleanly in `data/nettrack_stderr.log`.

## 2. Daily Backup Verification
- [ ] Inspect the daily 2:00 AM MySQL backup log at `D:\Backups\NetTrack\backup.log` and confirm 7 consecutive successful archives.
- [ ] Verify at least one backup archive can be listed/restored in a staging check without errors.
- [ ] Confirm `data/.fernet.key` is backed up securely offline (Vault passwords depend on it).

## 3. Security & Audit Log Spot-Check (`security_audit_logs`)
- [ ] Open `/audit-logs` (as `admin` or `manager`) or export CSV via `GET /api/audit-logs/export`.
- [ ] Spot-check `LOGIN_FAILED` and `ACCESS_DENIED` entries for unexpected IPs or privilege probing.
- [ ] Review `REMOTE_SESSION_START` / `REMOTE_SESSION_END` durations and `FILE_UPLOAD` / `FILE_DOWNLOAD` / `FILE_DELETE` events.
- [ ] Verify `REMEDIATION_TRIGGERED` / `REMEDIATION_COMPLETED` / `REMEDIATION_FAILED` entries match ticket activity.

## 4. Top Repeat-Offender Devices & VLANs
| Rank | Hostname / IP | VLAN | Ticket Count (7d) | Top Trigger / Root Cause | Follow-up Action |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | | | | | |
| 2 | | | | | |
| 3 | | | | | |

## 5. Experience-Level Agreement (XLA) Score Review
- **30-Day Average XLA Rating** (`/api/analytics/xla` or Dashboard): `___ / 5.0`
- **Total Feedback Responses**: `___`
- **Low-Rating (1–2 Star) Comments Reviewed**:
  - Notes:

## 6. Technician Requests for Future Whitelisted Playbooks
| Requested Playbook | Target Problem | Proposed Static Command / Action | Risk Level | Approved (Y/N) |
| :--- | :--- | :--- | :--- | :--- |
| | | | | |
| | | | | |
