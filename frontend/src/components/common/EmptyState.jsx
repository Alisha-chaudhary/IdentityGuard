function EmptyState({ children, role = "status", className, as: Component = "p" }) {
  return (
    <Component
      className={`empty-state${className ? ` ${className}` : ""}`}
      role={role}
    >
      {children}
    </Component>
  );
}

export default EmptyState;
