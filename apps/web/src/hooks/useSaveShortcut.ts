import { useLayoutEffect } from "react";

export function useSaveShortcut(triggerSave: () => void, shortcutDisabled: boolean) {
  useLayoutEffect(() => {
    if (shortcutDisabled) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "s") {
        event.preventDefault();
        triggerSave();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [triggerSave, shortcutDisabled]);
}
