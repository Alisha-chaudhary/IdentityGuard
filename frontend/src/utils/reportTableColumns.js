function reportTableColumns(reportKey) {
  const columnsByReport = {
    identities: ["IDENTITY", "DEPARTMENT", "STATUS", "ROLES"],
    requests: ["ROLE", "REQUESTER", "TARGET", "STATUS", "REQUESTED"],
    reviews: ["CYCLE", "STATUS", "ITEMS", "PENDING", "COMPLETION"],
    assignments: ["USER", "ROLE", "DEPARTMENT", "STATUS", "PRIVILEGED"],
    pam: ["REQUESTER", "ACCOUNT", "SAFE", "REQUEST STATUS", "CHECKOUT STATUS"],
    audit: ["ACTOR", "TYPE", "ACTION", "RESULT", "TIME"],
    sod: ["USER", "DEPARTMENT", "CONFLICTING ROLES", "DESCRIPTION"],
  };
  return columnsByReport[reportKey] || [];
}

export default reportTableColumns;
