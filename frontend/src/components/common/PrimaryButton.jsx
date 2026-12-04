function PrimaryButton({ children, onClick, disabled, type = "button", className }) {
  return (
    <button
      type={type}
      className={`primary-button${className ? ` ${className}` : ""}`}
      onClick={onClick}
      disabled={disabled}
    >
      {children}
    </button>
  );
}

export default PrimaryButton;
