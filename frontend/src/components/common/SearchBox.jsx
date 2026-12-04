function SearchBox({ ariaLabel, placeholder, value, onChange, onClear }) {
  return (
    <label className="search-box">
      <span>⌕</span>
      <input
        aria-label={ariaLabel || "Search"}
        placeholder={placeholder || "Search..."}
        value={value}
        onChange={onChange}
      />
      {value && (
        <button
          type="button"
          className="search-clear"
          aria-label="Clear search"
          onClick={onClear}
        >
          ×
        </button>
      )}
      {!value && <kbd>/</kbd>}
    </label>
  );
}

export default SearchBox;
