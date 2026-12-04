function StatusPill({ children, variant, className, title }) {
  return (
    <span
      className={`status-pill${variant ? ` ${variant}` : ""}${
        className ? ` ${className}` : ""
      }`}
      title={title}
    >
      {children}
    </span>
  );
}

export default StatusPill;
