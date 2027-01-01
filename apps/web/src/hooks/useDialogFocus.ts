import { useEffect, useRef, type RefObject } from "react";

const focusable =
  'button:enabled, a[href], input:enabled, select:enabled, textarea:enabled, [tabindex]:not([tabindex="-1"]):not(:disabled)';

/** Keep the opener across re-renders. Busy dialogs still trap Tab but cannot be dismissed. */
export function useDialogFocus(
  open: boolean,
  onDismiss: (() => void) | undefined,
  initialFocus?: RefObject<HTMLElement | null>,
) {
  const dialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const opener = document.activeElement;
    initialFocus?.current?.focus();
    return () => {
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, [open, initialFocus]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && onDismiss) {
        event.preventDefault();
        onDismiss();
        return;
      }
      const dialog = dialogRef.current;
      if (event.key !== "Tab" || !dialog) return;

      const controls = dialog.querySelectorAll<HTMLElement>(focusable);
      const first = controls[0];
      const last = controls[controls.length - 1];
      const active = document.activeElement;
      const outside = active === dialog || !dialog.contains(active);
      if (outside || !controls.length || active === (event.shiftKey ? first : last)) {
        event.preventDefault();
        (event.shiftKey ? last : first)?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onDismiss]);

  return dialogRef;
}
