import { useDialogFocus } from "../hooks/useDialogFocus";
import { useEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent } from "react";

export interface CommandPaletteItem {
  id: string;
  label: string;
  category: string;
  onSelect: () => void;
}

export interface CommandPaletteProps {
  open: boolean;
  items: CommandPaletteItem[];
  onClose: () => void;
}

export function CommandPalette({ open, items, onClose }: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const dialogRef = useDialogFocus(open, onClose, inputRef);

  const filtered = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) {
      return items.slice(0, 24);
    }
    return items
      .filter(
        (item) =>
          item.label.toLowerCase().includes(trimmed) ||
          item.category.toLowerCase().includes(trimmed),
      )
      .slice(0, 24);
  }, [items, query]);

  useEffect(() => {
    if (!open) {
      return;
    }
    setQuery("");
    setActiveIndex(0);
  }, [open]);

  useEffect(() => {
    if (activeIndex >= filtered.length) {
      setActiveIndex(0);
    }
  }, [filtered.length, activeIndex]);

  if (!open) {
    return null;
  }

  const handleInputKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown" && filtered.length > 0) {
      event.preventDefault();
      setActiveIndex((idx) => (idx + 1) % filtered.length);
    } else if (event.key === "ArrowUp" && filtered.length > 0) {
      event.preventDefault();
      setActiveIndex((idx) => (idx - 1 + filtered.length) % filtered.length);
    } else if (event.key === "Enter" && filtered[activeIndex]) {
      event.preventDefault();
      const target = filtered[activeIndex]!;
      onClose();
      target.onSelect();
    }
  };

  return (
    <div className="modal-backdrop" role="presentation">
      <div
        ref={dialogRef}
        tabIndex={-1}
        className="modal-card modal-palette"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
      >
        <div className="palette-input-row">
          <input
            ref={inputRef}
            type="search"
            className="modal-input"
            aria-label="Search commands, PRDs, and tasks"
            placeholder="Jump to repository, PRD, task, or lens..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={handleInputKeyDown}
          />
          <button type="button" className="btn-ghost" onClick={onClose}>
            Esc
          </button>
        </div>

        <div className="palette-results" role="listbox" aria-label="Matching commands">
          {filtered.length === 0 ? (
            <p className="pane-muted">No matching commands or tasks.</p>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={idx === activeIndex}
                className={`palette-item ${idx === activeIndex ? "is-active" : ""}`}
                onClick={() => {
                  onClose();
                  item.onSelect();
                }}
              >
                <span className="palette-item-label">{item.label}</span>
                <span className="palette-item-cat">{item.category}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
