# Project Guidance

## User Preferences

- Dark navy background with clean, minimal layouts
- Professional cybersecurity theme, not hacker-style
- Blue primary actions, green safe, amber caution, red danger
- Modern typography, Lucide icons, rounded panels, subtle shadows, smooth animations
- Compact layout sized for a Chrome extension popup
- Simple, polished, responsive, beginner-friendly
- Desktop-first presentation, not a mobile app

## Accepted Requirements

- Five screens: Home, Scan URL, Logs, Full Details, Warning Page
- Home with logo, protection toggle, current site, circular risk score, risk level, explanation, detection signals, Full Details and Scan URL buttons
- Scan URL with input, Scan button, sample score, risk level, explanation, warning signs, and recommendation
- Logs with date, time, domain, risk level, action, search, risk filters, and clickable record details
- Full Details with privacy settings, protection preferences, local history controls, clear history, and protection-lock settings
- Warning Page with detected reasons, Go Back to Safety, and Continue Anyway with confirmation modal
- Mock data and simulated interactions; functional tabs, buttons, switches, filters, modals, and navigation
- Frontend design only; no backend, login, or real detection
- App reads as a real browser extension popup anchored under the toolbar, not a mobile app frame
- Full Details opens a full-screen desktop-sized page showing all extension features and details

## Verified Commands

- **typecheck**: `pnpm typecheck`
- **fix**: `pnpm fix`
- **build**: `pnpm build`

## Learnings

- Shared prototype state lives in src/frontend/src/lib/securebrowse-data.ts via AppStateContext + useAppState; pages read protectionEnabled, history, settings, currentSite and call setProtectionEnabled/updateSettings/addScan/clearHistory.
- Risk helpers live in src/frontend/src/lib/risk.ts (RiskLevel, riskMeta, riskLevelFromScore, clampScore); routes are /, /scan, /logs, /settings, /warning with Layout in src/frontend/src/components/layout/Layout.tsx.
- Biome rejects role="group" on a div (useSemanticElements); use a fieldset with an sr-only legend for chip filter groups, and give role=progressbar elements tabIndex={0}.
- Radix Switch needs aria-labelledby pointing at a visible label id; wrap toggles in a shared SettingRow for consistency.
- Design tokens are dark-only in src/frontend/src/index.css; tailwind.config.js shadows use oklch() literals and kebab-case keys must stay quoted.
- Layout renders BrowserChrome above a fixed-height popup panel (h-[calc(100dvh-104px)] max-h-[640px]); main is the only overflow-y-auto region.
- The full details page lives at /details outside the popup frame; RootLayout branches on useRouterState pathname so full-screen routes skip the popup Layout shell.
- Home's Full Details button links to /details, and the Logs header carries its own /details link.
- surface-sunken and surface-raised are CSS utility classes only, not Tailwind color tokens; bg-surface-sunken/90 generates no CSS.
- Protection state is duplicated: App.tsx holds protectionEnabled separately from settings.protectionEnabled, and SettingsPage writes the latter, which no other screen reads.
