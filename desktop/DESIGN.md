# AEGIS Desktop Workbench Design System

- **Surface mode:** `operate`
- **Governing policy:** `desktop/AGENTS.md` (native chrome `decorations: true`, calm dark/light operator surfaces, short state-bound transitions only, zero decorative infinite motion, minimum `>= 24px` WCAG 2.2 AA interactive targets, `rem` UI scaling across `Tall` / `Grande` / `Venti` / `Trenta` without CSS `zoom`).

## 1. Semantic Token Specification (Dark, Light & Shared)

| Token | Value | Type | Theme | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--surface-0` | `#0e1014` | color | dark | Primary canvas background |
| `--surface-1` | `#14171d` | color | dark | Sidebar and topbar chrome surface |
| `--surface-2` | `#1a1e26` | color | dark | Elevated card and composer container |
| `--surface-3` | `#222732` | color | dark | Interactive hover and active panel surface |
| `--surface-0` | `#f7f8fa` | color | light | Primary light canvas background |
| `--surface-1` | `#ffffff` | color | light | Sidebar and card container |
| `--surface-2` | `#eef1f6` | color | light | Subtle inset surface |
| `--surface-3` | `#e3e7ef` | color | light | Interactive hover and active surface |
| `--text-primary` | `#edf1f7` | color | dark | Primary reading copy (WCAG >= 12:1 on `--surface-0`) |
| `--text-secondary` | `#c2cad8` | color | dark | Secondary labels and descriptions |
| `--text-muted` | `#9ba6b8` | color | dark | Muted timestamps and metadata |
| `--text-faint` | `#7d889b` | color | dark | Subtle placeholders (monotonically darker than `--text-muted`) |
| `--text-primary` | `#12161f` | color | light | Primary light copy |
| `--text-secondary` | `#2f3848` | color | light | Secondary light labels |
| `--text-muted` | `#4a5568` | color | light | Muted light metadata |
| `--text-faint` | `#647084` | color | light | Subtle light placeholders |
| `--line` | `rgba(255, 255, 255, 0.09)` | color | dark | Standard hairline border |
| `--line-strong` | `rgba(255, 255, 255, 0.16)` | color | dark | Interactive border emphasis |
| `--line` | `rgba(15, 23, 42, 0.11)` | color | light | Standard light hairline border |
| `--line-strong` | `rgba(15, 23, 42, 0.22)` | color | light | Strong light interactive border |
| `--accent` | `#5b9bff` | color | dark | Primary operator accent |
| `--accent-soft` | `rgba(91, 155, 255, 0.16)` | color | dark | Soft accent tint |
| `--accent` | `#1d5fe0` | color | light | Primary light operator accent |
| `--accent-soft` | `rgba(29, 95, 224, 0.12)` | color | light | Light soft accent tint |
| `--focus-ring` | `#93c5fd` | color | dark | High-contrast >=3:1 keyboard focus outline |
| `--focus-ring` | `#1d4ed8` | color | light | High-contrast >=3:1 keyboard focus outline |
| `--ok` | `#4ade80` | color | dark | Verified success status |
| `--warning` | `#f59e0b` | color | dark | Caution / degraded warning status |
| `--error` | `#f87171` | color | dark | Error / failed status (replaces deprecated `--danger`) |
| `--ok` | `#15803d` | color | light | Light verified success status |
| `--warning` | `#b45309` | color | light | Light warning status |
| `--error` | `#b91c1c` | color | light | Light error status |
| `--selection-bg` | `rgba(91, 155, 255, 0.28)` | color | dark | Dark selection highlight |
| `--selection-fg` | `#f8fafc` | color | dark | Dark selection text |
| `--selection-bg` | `rgba(29, 95, 224, 0.18)` | color | light | Light selection highlight |
| `--selection-fg` | `#0f172a` | color | light | Light selection text |
| `--subagent-live-bg` | `rgba(30, 48, 84, 0.50)` | color | dark | Running subagent card surface |
| `--subagent-live-fg` | `#dbeafe` | color | dark | Running subagent text |
| `--subagent-live-bg` | `#eff6ff` | color | light | Light running subagent card surface |
| `--subagent-live-fg` | `#1e3a8a` | color | light | Light running subagent text |
| `--subagent-result-bg` | `rgba(24, 58, 39, 0.48)` | color | dark | Completed subagent card surface |
| `--subagent-result-fg` | `#dcfce7` | color | dark | Completed subagent text |
| `--subagent-result-bg` | `#f0fdf4` | color | light | Light completed subagent card surface |
| `--subagent-result-fg` | `#14532d` | color | light | Light completed subagent text |
| `--subagent-cancel-bg` | `rgba(82, 27, 36, 0.45)` | color | dark | Cancelled subagent surface |
| `--subagent-cancel-fg` | `#fecaca` | color | dark | Cancelled subagent text |
| `--subagent-cancel-bg` | `#fef2f2` | color | light | Light cancelled subagent surface |
| `--subagent-cancel-fg` | `#991b1b` | color | light | Light cancelled subagent text |
| `--font-ui` | `system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif` | fontFamily | shared | Native OS UI font stack (`operate` mode) |
| `--font-mono` | `ui-monospace, "Cascadia Code", "SFMono-Regular", Consolas, monospace` | fontFamily | shared | Explicit monospace font for code, IDs, commands |
| `--z-base` | `0` | number | shared | Document flow layer |
| `--z-sticky` | `10` | number | shared | Sticky headers and resize handles |
| `--z-panel` | `20` | number | shared | Sidebars and docked inspector panels |
| `--z-popover` | `40` | number | shared | Portaled menus, tooltips, selects, popovers |
| `--z-modal` | `60` | number | shared | Modal backdrops and dialogs |
| `--z-toast` | `80` | number | shared | Urgent status banners and toasts |
| `--ease-out` | `cubic-bezier(0.23, 1, 0.32, 1)` | cubicBezier | shared | Responsive deceleration curve |
| `--motion-fast` | `140ms` | duration | shared | State transition duration |
| `--motion-normal` | `180ms` | duration | shared | Panel open/close duration |

## 2. Deterministic Layout & Interaction Rules

- RULE: Keep native Tauri window chrome (`decorations: true`) and pure semantic CSS Cascade Layers (`@layer reset, tokens, layout, components, overlays, utilities`) with zero Tailwind runtime.
- RULE: Enforce `>= 24px` minimum interactive target size (`28px–36px` comfortable height for icon buttons, range sliders, and modal inputs).
- RULE: Use `:root` `font-size` (`rem`) scaling for `Tall` (`0.92`), `Grande` (`1.00`), `Venti` (`1.08`), and `Trenta` (`1.16`) so overlays portaled to `document.body` never desynchronize from trigger geometry.
- ANTI: Never apply CSS `zoom` to `#root`, never embed `<input>` directly inside `role="menu"` or `role="listbox"`, never use `<button role="listitem">`, and never add infinite decorative animations.
