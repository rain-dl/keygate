// Copies text to the system clipboard. The async Clipboard API is only
// available in a secure context (HTTPS or localhost), so a portal opened by
// LAN address over HTTP must fall back to the legacy selection + copy
// command; otherwise copy buttons silently do nothing there.
export async function copyText(text: string): Promise<boolean> {
  if (window.isSecureContext && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // Permission denied or document not focused: try the legacy path.
    }
  }
  return legacyCopy(text)
}

function legacyCopy(text: string): boolean {
  if (!document.body) return false
  const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null
  const selection = document.getSelection()
  const savedRange = selection && selection.rangeCount > 0 ? selection.getRangeAt(0).cloneRange() : null
  const textarea = document.createElement("textarea")
  textarea.value = text
  textarea.setAttribute("readonly", "")
  // Off-screen and transparent, yet focusable so select() works. Fixed
  // positioning keeps the page from scrolling when focus moves.
  textarea.style.position = "fixed"
  textarea.style.top = "0"
  textarea.style.left = "-9999px"
  textarea.style.opacity = "0"
  textarea.style.pointerEvents = "none"
  document.body.appendChild(textarea)
  try {
    textarea.focus({ preventScroll: true })
    textarea.select()
    textarea.setSelectionRange(0, text.length)
    return document.execCommand("copy")
  } catch {
    return false
  } finally {
    textarea.remove()
    try {
      if (savedRange && selection) {
        selection.removeAllRanges()
        selection.addRange(savedRange)
      }
      if (previous?.isConnected) {
        previous.focus({ preventScroll: true })
      }
    } catch {
      // Restoring focus and selection is best effort.
    }
  }
}
