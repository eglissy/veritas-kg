# Design System: Veritas-KG

> Generated via `ui-ux-pro-max` (`enterprise financial compliance audit console`, `--density 8 --motion 2 --variance 3`).

## Design Dials
- **Variance:** 3/10 — Centered / Minimal
- **Motion:** 2/10 — Subtle (`prefers-reduced-motion` respected)
- **Density:** 8/10 — Dense / Dashboard (8–32px spacing scale)

## Layout Pattern
- **App Shell:** Fixed left sidebar (`264px`) + Top contextual header + KPI / Status strip + Primary data table / graph canvas + Detail inspector panel.
- **Optimization Goal:** Internal financial compliance & audit workflow — optimize for scan speed, keyboard navigation, WCAG 2.2 AA accessibility, and high data density rather than marketing conversion.
- **Responsive Breakpoints:** `375px` (mobile), `768px` (tablet), `1024px` (compact desktop), `1440px` (wide workstation).

## Style
- **Minimalism & Swiss Style** — Crisp 1px borders (`#CBD5E1`), neutral slate surfaces (`#F8FAFC` / `#FFFFFF`), high-contrast ink (`#0F172A`), restrained semantic status tokens, zero decorative gradients or glassmorphism.

## Semantic Color Tokens
| Role | Hex | CSS Variable | Contrast / Usage |
| :--- | :--- | :--- | :--- |
| Primary | `#1E3A5F` | `--color-primary` | Trust Navy — primary actions, active nav, policy nodes |
| On Primary | `#FFFFFF` | `--color-on-primary` | 11.4:1 on `#1E3A5F` |
| Secondary | `#2563EB` | `--color-secondary` | Links, secondary focus highlights |
| Accent / Verified | `#15803D` | `--color-accent-ink` | 5.0:1 WCAG AA ink on `#FFFFFF` / `#F0FDF4` |
| Background | `#F8FAFC` | `--color-background` | App canvas |
| Foreground | `#0F172A` | `--color-foreground` | Primary body ink (17.9:1 on `#FFFFFF`) |
| Card | `#FFFFFF` | `--color-card` | Primary panel surface |
| Muted Surface | `#E9EEF5` | `--color-muted` | Table headers, secondary containers |
| Muted Foreground | `#475569` | `--color-muted-foreground` | Secondary metadata ink (7.5:1 on `#FFFFFF`) |
| Border | `#CBD5E1` | `--color-border` | Structural 1px borders & dividers |
| Destructive | `#B91C1C` | `--color-destructive` | High/Critical risk, `SUPERSEDES`, `RESTRICTED` (6.4:1 on `#FFFFFF`) |
| Warning | `#B45309` | `--color-warning` | Medium risk, abstention status (5.0:1 on `#FFFFFF`) |
| Focus Ring | `#1E3A5F` | `--color-ring` | 2px visible `:focus-visible` outline |

## Typography
- **UI & Headings:** `IBM Plex Sans` (weights 400, 500, 600, 700; `font-display: swap`; system sans fallback)
- **Data, Currency, Hashes & Scores:** `IBM Plex Mono` (`font-variant-numeric: tabular-nums`)
- **Base Body Size:** `14px` desktop (`16px` mobile inputs to prevent iOS zoom), `line-height: 1.55`, prose measure `<= 72ch`.

## Iconography & Data Visualization Discipline
- **Icons:** Consistent `1.5px` stroke outline SVG icons (`16px` / `18px`), zero emojis. Decorative icons carry `aria-hidden="true"`; icon-only buttons carry `aria-label`.
- **Knowledge Graph Accessibility:** Distinct node shapes by `EntityType` (Square = `POLICY`, Circle = `ROLE`, Diamond = `THRESHOLD`, Hexagon = `CONTROL`, Triangle = `RISK`) so color is never the sole indicator; paired with explicit zoom/center/reset buttons (WCAG 2.2 AA dragging alternative) and a keyboard-navigable centrality/adjacency table.
