function SubtleButton({ children, onClick, disabled, type = "button", className }) {
  return (
    <button
      type={type}
      className={`subtle-button${className ? ` ${className}` : ""}`}
      onClick={onClick}
      disabled={disabled}
    >
      {children}
    </button>
  );
}

export default SubtleButton;
