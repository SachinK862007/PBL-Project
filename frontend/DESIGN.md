# Design Brief

## Direction

SecureBrowse — a calm, instrument-panel trust console that tells you in one glance whether the page you are on is safe.

## Tone

Refined dark-mode minimalism with precision-instrument detailing: near-black navy surfaces, one electric blue signal color, and status colors used as data — never decoration.

## Differentiation

The circular risk gauge is the hero: a blue-to-green arc on a sunken track with a soft light pool behind it, so safety reads as a measured instrument value rather than a badge.

## Color Palette

| Token      | OKLCH           | Role                                        |
| ---------- | --------------- | ------------------------------------------- |
| background | 0.155 0.026 262 | Deep navy app canvas                        |
| foreground | 0.965 0.008 250 | Primary text, near-white                    |
| card       | 0.215 0.03 263  | Rounded panels above the canvas             |
| primary    | 0.64 0.185 258  | Electric blue actions, active nav, gauge    |
| accent     | 0.68 0.15 252   | Secondary blue highlights, links            |
| muted      | 0.27 0.026 263  | Sunken tracks, chips, secondary surfaces    |
| success    | 0.76 0.155 158  | Safe status, verified chips, gauge end      |
| warning    | 0.81 0.145 78   | Caution status and signal severity          |
| destructive| 0.63 0.2 22     | High-risk status, warning page, danger CTA  |

## Typography

- Display: Space Grotesk — wordmark, screen titles, score numerals, section headings
- Body: DM Sans — labels, body copy, list rows, buttons
- Mono: Geist Mono — domains, URLs, timestamps, score denominators
- Scale: score `text-5xl font-bold tabular`, h1 `text-xl font-semibold tracking-tight`, label `text-[11px] font-semibold uppercase tracking-widest text-muted-foreground`, body `text-sm`

## Elevation & Depth

Three surfaces only — `background` canvas, `card` panels with `shadow-panel` and a 1px border, `surface-raised` for nested rows — plus `shadow-elevated` for modals and `shadow-primary-glow` under the primary button.

## Structural Zones

| Zone    | Background                     | Border          | Notes                                              |
| ------- | ------------------------------ | --------------- | -------------------------------------------------- |
| Header  | `bg-card/80` backdrop blur     | `border-b`      | Shield mark + wordmark left, protection pill right  |
| Content | `bg-background` + `bg-ambient` | —               | Cards stacked with 12px gaps, gauge card emphasized |
| Tab bar | `bg-card/95` backdrop blur     | `border-t`      | Four Lucide tabs, active tab gets blue tint pill    |

## Spacing & Rhythm

380px popup shell with 16px side padding, 12px card gaps, 20px card padding, and 8px micro-spacing inside rows; density tightens, never the type.

## Component Patterns

- Buttons: 10px radius, primary solid blue with `shadow-primary-glow`, secondary `bg-secondary` outlined, hover brightens and lifts 1px
- Cards: 16px radius, `bg-card` with `border-border` and `shadow-panel`, inner rows on `surface-raised` at 12px radius
- Badges: pill shaped, tinted status background at ~15% with matching solid text and Lucide icon, never color-only meaning

## Motion

- Entrance: cards `animate-fade-in-up` staggered 60ms, gauge arc fills over 900ms ease-out
- Hover: 150–300ms `transition-smooth` on background, border, and transform
- Decorative: `animate-pulse-ring` behind the active protection dot, shimmer sweep during simulated scans

## Constraints

- Dark navy only — no light theme toggle anywhere in the UI
- Semantic tokens only; never raw hex, `rgb()`, or arbitrary color classes
- Status color must always pair with a text label or icon, never color alone
- Popup-first: everything must fit a 380px-wide shell and stay legible at that width

## Signature Detail

The gauge's blue-to-green arc over a sunken track with a radial light pool behind it — safety expressed as instrument telemetry, not a badge.
