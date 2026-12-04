function Panel({ children, className, as: Component = "section" }) {
  return (
    <Component className={`panel${className ? ` ${className}` : ""}`}>
      {children}
    </Component>
  );
}

export default Panel;
