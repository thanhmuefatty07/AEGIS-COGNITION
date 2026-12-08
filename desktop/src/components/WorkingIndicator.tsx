/**
 * Lightweight zero-dependency working indicator replacing `thinking-orbs`
 * (saves ~25 KB JS and removes runtime `<style>` tag injection under strict CSP).
 * Respects `prefers-reduced-motion` via CSS tokens (`--motion-fast`, `@media (prefers-reduced-motion: reduce)`).
 */
export function WorkingIndicator({ label = "Working" }: { label?: string }) {
  return (
    <span className="working-indicator" role="status" aria-label={label}>
      <span className="working-indicator-dot" aria-hidden="true" />
      <span className="working-indicator-dot" aria-hidden="true" />
      <span className="working-indicator-dot" aria-hidden="true" />
    </span>
  );
}
