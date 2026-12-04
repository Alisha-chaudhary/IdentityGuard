function getAuditStatus(item) {
  const result = String(item?.result ?? "").toUpperCase();

  if (result.includes("DENIED") || result.includes("FAIL")) {
    return "Denied";
  }

  if (result === "SUCCESS") {
    return "Success";
  }

  return item?.result || "Recorded";
}

export default getAuditStatus;
