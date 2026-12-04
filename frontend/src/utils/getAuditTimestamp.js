function getAuditTimestamp(item) {
  return (
    item?.created_at ??
    item?.occurred_at ??
    item?.timestamp ??
    item?.event_time ??
    item?.createdAt ??
    null
  );
}

export default getAuditTimestamp;
