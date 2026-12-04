function ActivityRow({ children, className }) {
  return (
    <div className={`activity-row${className ? ` ${className}` : ""}`}>
      {children}
    </div>
  );
}

export default ActivityRow;
