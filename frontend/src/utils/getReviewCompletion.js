function getReviewCompletion(report) {
  const items = report?.total_review_items ?? 0;
  const pending = report?.pending_decisions ?? 0;

  if (!items) return null;

  return Math.round(((items - pending) / items) * 100);
}

export default getReviewCompletion;
