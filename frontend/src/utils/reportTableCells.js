import formatDateTime from "./formatDateTime.js";
import getAuditStatus from "./getAuditStatus.js";

function reportTableCells(reportKey, item) {
  const cellsByReport = {
    identities: () => [
      item.full_name || item.username,
      item.department || "—",
      item.status || "—",
      String(item.role_assignment_count ?? 0),
    ],
    requests: () => [
      item.role_name || "Role request",
      item.requester_username || "—",
      item.target_username || "—",
      item.status || "—",
      formatDateTime(item.requested_at),
    ],
    reviews: () => [
      item.name || "Access review",
      item.status || "—",
      String(item.total_count ?? 0),
      String(item.pending_count ?? 0),
      item.completion_percentage != null
        ? `${Math.round(item.completion_percentage)}%`
        : "—",
    ],
    assignments: () => [
      item.username || "—",
      item.role_name || "—",
      item.department || "—",
      item.assignment_status || "—",
      item.is_privileged ? "Yes" : "No",
    ],
    pam: () => [
      item.requester_username || "—",
      `${item.account_name} · ${item.system_name}`,
      item.safe_name || "—",
      item.request_status || "—",
      item.checkout_status || "—",
    ],
    audit: () => [
      item.actor || "—",
      item.event_type || "—",
      item.action || "—",
      getAuditStatus(item),
      formatDateTime(item.timestamp),
    ],
    sod: () => [
      item.username || "—",
      item.department || "—",
      (item.conflicting_roles ?? []).join(", ") || "—",
      item.description || "—",
    ],
  };
  return (cellsByReport[reportKey] || (() => ["—"]))();
}

export default reportTableCells;
