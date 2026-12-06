# Greywatch — Session Project State

## 2026-12-06 — Backend v0.2.1 workstreams implemented + merged into `main`

**Status:** Applied and merged (5 feature branches), full backend suite
**1112 passed, 254 warnings**. Not pushed. Frontend workstreams deliberately
untouched (a separate frontend agent handles WS3/WS6/WS4-frontend/WS7-frontend).

Five parallel agents, each in an isolated git worktree/branch, merged into
`main` with **no textual conflicts**:

| Branch | Commit | What landed |
|--------|--------|-------------|
| `chore/release-hygiene` | `d434bc5` | BAK-006 + AUTH-001 regression tests (fail-without-fix proven), `docs/BACKUP_RESTORE_DRILL.md` (drill PASSED on a DB copy). Deps were already pinned — plan premise stale. |
| `feat/operator-session` | `78afa06` | `GET /api/v1/me` → `{method: loopback|token, authenticated, operator{name,email}}`; Caddy basic-auth caveat documented. |
| `feat/backend-followups` | `69c0339` | `GET /events?offset=`, `GET /health?schema_check=1` (read-only), DB-002 busy-timeout constants. API-001/MIG-003/RL-001 deferred with reasons (`docs/FOLLOWUPS.md`). |
| `feat/rule-registry` | `59f566e` | `backend/app/rules.py` registry; `get_alert_detail()`/`_protected_event_ids` driven by rule evidence (SSH/Suricata SQL unchanged). New rules: `SUDO_ABUSE` (T1548.003), `NEW_USER_CREATED` (T1136.001), `SSH_LOGIN_NEW_SOURCE` (T1078/T1021.004), `PORT_SCAN` (T1046), `PAM_AUTH_FAILURE_BURST` (T1110). |
| `feat/notify` | `a85f379` | `backend/app/notify.py` webhook + SMTP delivery, durable outbox, retry→dead-letter, HMAC, digest; migration v5 (`notification_targets/outbox/deliveries`) registered in registry/schema/runner; `/api/v1/admin/notifications*` routes; `docs/NOTIFICATIONS.md`. |

**Combined verification (actual):**
- `python3 -m pytest backend/tests -q` → **1112 passed, 254 warnings** (baseline
  1027 + 10 operator + 20 hygiene + 9 followups + 34 rules + 12 notify).
  Run once after clearing stale `__pycache__` so paths report the real repo.
- Fresh-DB smoke test with a token: `/health` 200 (`schema_ready`),
  `/health?schema_check=1` → `state=current, applied=5, latest=5`,
  `/api/v1/me` → `method=token`, `/api/v1/events?offset=0` 200,
  notifications create + list 200, migration v5 applied.
- No conflict markers; no `*.db`/secrets committed; real `data/greywatch.db`
  untouched.

**Merge note:** three branches touched `siem.py` (followups: connection/retention;
rules: detection/evidence; notify: alert-creation enqueue) and three touched
`main.py`; git `ort` merged them cleanly. Cleanup: the 5 worktrees under
`/tmp/opencode/` were removed after merge; branches are kept.

**Remaining:** frontend WS3/WS6 + real-session UI + e2e fix (separate agent);
then push/PR when the user decides.

## 2026-12-06 — Next-milestone plan written (`plan.md`)

**Status:** Applied. New file `plan.md` at the repo root; no code changed.

- Wrote the plan for the next milestone, **v0.2.1 ("notify + identity")**, from
  the current tree (README, CHANGELOG, `docs/PROJECT_STATE.md`, `docs/HANDOFF.md`,
  `memory/*`).
- Seven workstreams: WS1 webhook alert delivery (outbox + retries + audit, new
  migration v5), WS2 SMTP email, WS3 delivery UI, WS4 real operator session
  (`GET /api/v1/me`, stop the cosmetic login/profile), WS5 rule registry +
  new ATT&CK-mapped rules, WS6 collector health, WS7 release hygiene backlog.
- Includes execution phases, verification gates (pytest / bun lint+build+
  contrast / Playwright), decisions needed, risks, and a definition of done.
- Grounded facts used: alert delivery explicitly "planned for v0.2.1" (README);
  `get_alert_detail()` per-rule branch coupling (known issue #6); login/profile
  are frontend-only with no backend account (v0.2.0 UI entries above);
  pre-existing e2e failure `dashboard.spec.js:37` ('Overview' vs
  'Operational overview'); untracked `logo.svg` + `frontend/vite.demo.config.js`.

**Remaining:** plan awaits review; §7 decisions (auth model, email transport,
secrets-at-rest, UI placement, repo hygiene) before implementation.

## 2026-12-06 — Playwright spec for login + profile

**Status:** Applied, committed (`5dc715f`), pushed to `origin/main`.

- `frontend/tests/e2e/auth.spec.js` — four tests over the frontend-only auth UI:
  1. empty login is rejected (`Enter your email and password.`) and a filled
     login continues to `#/dashboard`;
  2. the account menu opens (Profile / Settings / Sign out), Profile navigates
     to `#/dashboard/profile` and the four panels render, Sign out → `#/login`;
  3. the password form flags a new/confirm mismatch;
  4. no uncaught page exceptions across login and profile.
- Runner: `bun x playwright test` (Node is not on PATH; bun executes the
  Playwright CLI). The config's `webServer` reuses the running dev server.
- Full suite (reused frontend + isolated backend
  `GREYWATCH_DB=/tmp/gw-e2e.db python3 -m uvicorn backend.app.main:app --port 8000`):
  **11 passed, 1 failed** — the failure is the pre-existing
  `tests/e2e/dashboard.spec.js:37` case-sensitive `toContainText('Overview')`
  against the h1 `Operational overview` (unchanged, unrelated).

## 2026-12-06 — Login page + operator profile section (frontend UI)

**Status:** Applied, committed (`57546e1`), pushed to `origin/main`.

Scope chosen by the user: **frontend UI only**. The backend has no user accounts
or login endpoint — Greywatch is single-operator (loopback trust, or a shared
Bearer token; Caddy basic auth in production).

**Added**
- `features/auth/LoginPage.jsx` — the `#/login` surface: Greywatch mark,
  email + password with validation, a "Forgot password?" notice, and a sign-in
  that continues to the dashboard after a short pending state. Title
  `Sign in · Greywatch`.
- `features/profile/ProfilePage.jsx` — the `#/dashboard/profile` page: Identity
  card (avatar initials, name, email, Operator badge), Profile form (display
  name/email + "Saved" feedback), Password form (current/new/confirm with a
  match check), and a Session panel (signed in as, method) with **Sign out**.
- `features/profile/operator.js` — placeholder operator identity + `initials()`.
- `components/layout/UserMenu.jsx` — avatar dropdown (Profile / Settings /
  Sign out); closes on outside click, Escape, or selection.

**Wired**
- `App.jsx` renders `LoginPage` for the `/login` path.
- `Dashboard.jsx` renders `ProfilePage` for `/dashboard/profile` and passes
  `onSignOut` (→ `/login`).
- `routes.js` adds `PROFILE_ITEM` and handles it in `navItemForPath` (kept out of
  `NAV_ITEMS` so it stays in the account menu, not the section nav).
- `Shell.jsx` / `TopBar.jsx` pass `onSignOut` and render `UserMenu`.
- Landing "Log in" now points at `#/login`.

**Bug fixed**
- The global button reset (`button { border: none; background: transparent }`)
  was **unlayered**, so it beat Tailwind utilities and every
  `Button variant="primary"` / `danger` across the app rendered flat. Moved the
  reset rules into `@layer base`; primary now `rgb(124,58,237)`, danger
  `rgb(127,29,29)` — verified via computed styles.

**Verification (actual, Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun`):**
- `#/login` renders (title, h1 "Sign in", 2 inputs); empty submit shows
  "Enter your email and password."; valid submit → `#/dashboard`.
- Account menu opens with `Profile`, `Settings`, `Sign out`; Profile →
  `#/dashboard/profile` with heading "Profile" and panels
  Identity/Profile/Password/Session; Sign out → `#/login`.
- All 9 dashboard routes render with no JS/page errors.
- `bun run lint` 0, `bun run build` 0, `bun run check:contrast` pass. Login and
  profile screenshots inspected at 1440×900 and 390×844.

**Remaining:** no real backend auth — login and profile state are local only.

## 2026-12-06 — How-it-works connector ends at node 04

**Status:** Applied, committed (`c4df759`), pushed to `origin/main`.

- The horizontal connector line on the **How it works** section spanned the whole
  container (`inset-x-0`), so it ran past node 04 to the right edge.
- It now starts at node 01's centre (22px) and ends at node 04's centre:
  `left: 22px; width: calc(75% + 18px)` (4 columns of `25% - 18px` with a 24px
  gap → three column+gaps = `75% + 18px`).

**Verification (actual):** node-01 centre minus line left = 0 and line right
minus node-04 centre = 0 at 1440x900, 1280x720, 1024x768; progress fill reaches
node 04. Screenshot inspected. `bun run lint` 0, `bun run build` 0.

## 2026-12-06 — Landing back to a single page (What / Why / How)

**Status:** Applied, committed (`ac3674e`), pushed to `origin/main`.

- Reverted the three separate routes. The home page is one scrolling page
  again: hero → **What is Greywatch** → **Why Greywatch exists** → **How it
  works** → footer.
- The components moved from `features/landing/pages/{WhatPage,WhyPage,HowPage}.jsx`
  to `features/landing/sections/{WhatSection,WhySection,HowSection}.jsx`;
  `LandingPage.jsx` composes `Hero` + the three sections. `App.jsx` no longer
  passes `path`, and the title is back to the single landing title
  (`Greywatch · Open-source SIEM for Linux`).
- The **How it works** section keeps the step-by-step reveal: 01 → 02 → 03 → 04
  one after another (~0.6s apart) with the connector filling, reduced-motion
  safe.
- Header unchanged: floating **GitHub + Log in**, no nav bar.

**Verification (actual, Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun`):**
- Home page section ids `top, what, why, how`; header links = `GitHub`,
  `Log in`, 0 nav elements; hero present; step titles render; no console errors;
  no horizontal overflow at 1440/1024/390.
- Stepping into view, step opacities ramp 01 → 02 → 03 → 04 in sequence.
- `bun run lint` 0, `bun run build` 0, `bun run check:contrast` pass.

## 2026-12-06 — Landing split into What / Why / How pages

**Status:** Applied, committed (`cd012a1`), pushed to `origin/main`.

- Three hash-routed pages: `#/` (What is Greywatch — hero + intro),
  `#/why` (Why Greywatch exists), `#/how` (How it works).
- Extracted the hero into `frontend/src/features/landing/Hero.jsx`;
  `LandingPage.jsx` is now the shared layout (header + footer) that renders the
  page for the current path via `pageFor(path)`.
- New `frontend/src/features/landing/pages/{WhatPage,WhyPage,HowPage}.jsx`.
- **How it works** reveals its four steps one after another with a GSAP
  timeline (each ~0.6s apart) and fills the connector behind them; it runs once
  when the track scrolls into view. Reduced motion shows all steps at once.
- `frontend/src/app/App.jsx` passes `path` to `LandingPage` and sets a
  per-page document title.
- Header: first built as a sticky nav bar with What/Why/How links, then
  reverted at the user's request to the original floating **GitHub + Log in**
  (top-right, transparent, absolute, no bar). **There is currently no in-page
  nav between the three pages** — they are reachable only by URL.

**Verification (actual, Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun`):**
- Each page loads by hash with the right `document.title` and `h2`; the hero is
  only on `#/`; header present on all three with only `GitHub` and `Log in`;
  header is `position: absolute`, transparent, 0px border; no console errors; no
  horizontal overflow at 1440/1024/390 (header also fits at 360).
- Step-by-step measured on `#/how`: step opacities ramp `01` (≈300–600ms) →
  `02` (≈750–1200ms) → `03` (≈1350–1800ms) → `04` (≈1950–2400ms).
- Reduced motion: step opacities `[1,1,1,1]` with no animation.
- `bun run lint` 0, `bun run build` 0, `bun run check:contrast` pass.

## 2026-12-06 — Landing: drop the why cards, add What / Why / How sections

**Status:** Applied, committed (`380d9b2`), pushed to `origin/main`.

The user asked to remove the six statement cards and structure the landing as
"what is greywatch" → "why is greywatch" → "how it works".

- Deleted the six translucent cards from `#why` and the whole card stack:
  `STATEMENT_CARDS`, `CARD_PLACEMENTS`, `StatementCard`, the `useGSAP` block that
  placed/collided/streamed them, the `ResizeObserver` + resize relayout, and the
  `whyStageRef` / `whyInnerRef` / `whyTextRef` refs. Dropped the now-unused
  lucide icon imports and the `ScrollTrigger` import.
- Rebuilt the page order as: hero (`#top`) → **What is Greywatch** (`#what`) →
  **Why Greywatch exists** (`#why`) → **How it works** (`#how`) → footer.
- `#what`: pill + a two-column heading/paragraph
  ("A small, self-hosted SIEM for Linux." + a description grounded in the README:
  ingests SSH/sudo/Suricata into one event model, runs detection rules, focused
  console; FastAPI + SQLite behind React).
- `#why`: the statement is now a plain centered section (pill + headline +
  paragraph), revealed with `AnimatedContent` — no pinned card stage.
- `#how`: restored the four `WORKFLOW` steps (Collect / Normalize / Detect /
  Investigate) as a 4-up card grid, `AnimatedContent` with stagger.

**Verification (actual, Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun`):**
- Sections at 1440x900, 1024x768, 390x844 = `top, what, why, how`; `0`
  `[data-why-card]` nodes; steps render Collect/Normalize/Detect/Investigate; no
  horizontal overflow; 0 console/page errors.
- Screenshots of `#what` and `#how` inspected visually.
- `bun run lint` 0, `bun run build` 0 (pre-existing chunk-size warning),
  `bun run check:contrast` all pass.

**Note:** the earlier card tweaks made in this same session (wider vertical
spacing, `backdrop-blur-[3px]`, copy showing through the cards) were superseded
by removing the cards entirely, so they are not in the tree.

## 2026-12-06 — Landing "why" section: cards stream continuously past the statement

**Status:** Applied, committing now.

The user's feedback was "card not come in speed way it should like in ref video
`/home/ry3k/Videos/Screencasts/Screencast From 2026-12-05 20-41-12.mp4`". The
reference (8.13s @ 60fps, 1918x868; frames extracted with `ffmpeg -vf fps=2`)
shows the headline **fixed in place** while the six cards **rise continuously
from the bottom, pass over the headline, and exit the top** — no card ever
settles into a resting spot.

- Removed the strictly-sequential rise-into-place arrival. The cards no longer
  have individual entrances; all six share one `y` tween
  (`yStart = fold + 40` → `yEnd = -groupBottom - 40`, duration `0.9` at
  timeline offset `0.08`). Because the travel and span are identical for every
  card, the group moves rigidly, the topmost card reaches the top first and the
  rest follow in turn.
- The rigid group keeps the scatter's shape for the whole scroll, so the
  rest-time collision resolution (no card covers another card's title/body)
  stays valid at every step.
- The statement still fades in alone when the section locks (`top top`, once)
  and still lifts away at the end (offset `0.86`); its `y` is constant while the
  cards pass.
- Corrected two now-stale comments (the old "different speeds" and
  "entrance animates the inner element" notes).

**Verification (actual, Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun`):**
- 1920x1080, 1440x900, 1280x720, 1024x768 at scroll progress
  0/0.1/0.2/0.3/0.45/0.6/0.75/0.9/1.0: worst card-card copy overlap **0 px²** at
  every stop, no horizontal overflow, 0 console/page errors.
- Cards stream from below the fold to past the top (1440x900 card `y`
  940 → -954); visible count climbs 0 → 1 → 2 → 4 → 6 → 6 → 4 → 2 → 0; the
  statement `y` stays 223px through the pass, then lifts and is at opacity 0 by
  progress 1.0.
- Reduced motion (1440x900, 390x844): all six cards `transform: none`,
  `position: static`, stage 1075px (not pinned), no overflow.
- Mobile 390x844: single column, 350px cards.
- `bun run lint` 0, `bun run build` 0 (pre-existing chunk-size warning),
  `bun run check:contrast` all pass.

**Commits:** `1f3fe49` is the parent; this change is committed on top (see
AGENT_LOG for the hash).

## 2026-12-05 — Landing "why" section: strictly sequential card arrivals

**Status:** Applied, committing.

The card entrances were staggered by `STEP = 0.03` while each entrance lasted
`ENTER_DUR = 0.25`, so six cards overlapped almost completely and read as one
group appearing at once.

- `STEP` is now `0.065` and `ENTER_DUR` `0.06` — the step is **greater than**
  the duration, so a card finishes entering before the next one starts.
- `ENTER_AT` moved `0.15 → 0.12`.
- The drift now starts at `ENTER_AT` for every card (previously each card
  started drifting at its own `enterAt + ENTER_DUR`). A shared start keeps
  every card at the same scroll offset, so the scatter holds its shape and the
  collision resolution stays valid.

**Verification (actual):** at 1440x900 and 1280x720, sweeping the entrance
window in 0.02 steps, exactly one card is mid-flight at any moment and the
visible count climbs 1 → 2 → 3 → 4 → 5 → 6 (card opacities
`[1,0.58,0,0,0,0]` → `[1,1,0.42,0,0,0]` → …). Card-card copy coverage 0 at
every stop; no horizontal overflow; 0 console/page errors; `bun run lint` 0,
`bun run build` 0, contrast pass.


## 2026-12-05 — Landing "why" section: cards scattered in the middle, in front

**Status:** Applied, committing.

The user supplied a reference frame (the Orchid "IAM Tools See Less and Less"
section) and asked for the cards clustered in the **middle** of the screen
overlapping the headline, layered **in front** of the text — not pushed to the
left and right edges as before.

- The two-column edge layout was replaced with a free scatter
  (`CARD_PLACEMENTS`): six `left`/`top` positions as a percentage of the stage
  width and a fraction of its height, applied at runtime. The old
  `CARD_SIDES` / `CARD_TOP_FRACTION` constants and the column-packing layout
  are gone.
- Cards are now layered **in front** of the statement: the statement block lost
  its `z-10` and the card container got `z-20`. In the reference the cards
  overlap the headline.
- A runtime collision pass pushes a card down when it would cover another
  card's title or body copy, so cards may overlap each other but never hide
  each other's text.
- Drift is now **uniform** (`travel = base` for every card). A per-card
  differential (`base + i * 4`) let cards creep onto each other's copy during
  the scroll — the rest-time collision resolution stopped holding — and was
  measured at 1280x720 clipping 4px of body copy at progress 1.05.

**Bug found and fixed while implementing:** `CARD_PLACEMENTS` initially held
`left` as a string (`'8%'`), so `(place.left / 100) * width` was `NaN` and the
inline `left` was silently dropped — every card fell back to `left: 0` and
stacked vertically down the left edge. `left` is now a plain number.

**Verification (actual, Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun`):**
- 1920x1080, 1440x900, 1280x720, 1024x900, 390x844 at scroll progress
  0/0.15/0.35/0.6/0.85/1.05: 0 card-card copy coverage, `scrollWidth ===
  clientWidth` at every stop, 0 console/page errors.
- Card x positions at 1440x900: 115, 749, 317, 950, 144, 634 — spread across
  the middle of the stage, overlapping the centred statement.
- Reduced motion (1440x900): card bodies `transform: none`, `opacity: 1`,
  wrapper `position: static`, sticky wrapper not pinned, no overflow.
- Mobile 390x844: all six cards `position: static`, single column, 350px wide.
- `bun run lint` 0, `bun run build` 0 (pre-existing chunk-size warning),
  `bun run check:contrast` all pass.


## 2026-12-05 — Landing "why" section: sequenced arrival

**Status:** Applied, committing.

The user asked for three specific behaviours, each replacing what the previous
session had implemented:

1. **The statement comes first, the cards follow.** `0a9722e` revealed the
   statement and all six cards as one unit. The reveal is now split: the
   statement fades in alone when the section locks to the top of the viewport
   (`start: 'top top'`, `once: true`), and the cards stay hidden until roughly
   15% into the scrubbed timeline.
2. **The cards fade in from below the fold.** They were fading in where they
   sit, which read as "spawning in the middle of the screen". Each card now
   starts `fold + 120px` below its resting spot (off-screen, clipped by the
   stage) and rises into place while fading in, staggered 0.03 apart.
3. **The text never shifts.** The statement's entrance no longer animates `y`
   at all — only opacity.

Implementation notes:
- The entrance animates the card *body* (`card.firstElementChild`); the drift
  animates the card *wrapper*. Two tweens on one property of one element would
  fight, so the two motions live on different elements.
- The drift tween now starts when that card's entrance finishes
  (`driftAt = enterAt + ENTER_DUR`) instead of at time 0, so a card does not
  drift upward while it is still travelling up into place. Duration is
  `1 - driftAt` so every card has landed by the end of the scrub.

**Verification (actual, Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun`):**
- 1920x1080, 1440x900, 1280x720, 1024x900, 390x844 at scroll progress
  0/0.15/0.35/0.6/0.85/1.05: 0 card-text coverage, 0 statement overlap,
  `scrollWidth === clientWidth` at every stop, 0 console/page errors.
- Sequence measured at 1440x900: text opacity 0 → 1 by progress 0.15 while all
  six cards are still at opacity 0; card opacities then ramp
  0.19 → 1.00 one after another between progress 0.15 and 0.45; card body
  offsets go 1020px → 0px (rising from below the fold).
- Statement `y` constant at 223px (1440x900) and 138px (1280x720) from
  progress 0.15 through 0.8, then lifts and hits opacity 0 at progress 1.0.
- Reduced motion (1440x900): card bodies `transform: none`, `opacity: 1`,
  `visibility: visible`, wrapper `position: static`, sticky wrapper not
  pinned, stage 1075px not 280vh, no overflow.
- Mobile 390x844: all six cards `position: static`, single column, 350px wide,
  no overflow.
- `bun run lint` 0, `bun run build` 0 (579.12 kB chunk, pre-existing size
  warning), `bun run check:contrast` all pass.


## 2026-12-05 — Drift convergence fix (cards clipped their own copy)

**Status:** Applied, committing.

- `0a9722e` shipped the scroll-drift, but its drift stagger was
  `0.45 * stage height + i * 22` — travel grew with the card's index, so the
  LOWER card in a column travelled *further* than the one above it. The two
  converged as they rose and the lower card's top edge clipped the upper
  card's last body line.
- Measured at 1280x720 (stage inner height 720px, card height 233px, resting
  gap ~8px, differential travel 44px per column neighbour): at scroll progress
  0.85 `Revocable ingest keys` covered `Triage and resolve`'s body by
  198x8px and `Single-host storage` covered `Collector health`'s body by
  198x8px; at 1.05 the overlap grew to 198x15px. 1920/1440/1024/390 passed
  only because their cards have more room.
- Fix: travel is now derived from the card's position in its column, so within
  a column the UPPER card travels further and the gap only ever widens. The
  two columns are offset by +/-18px so the stack still reads as layered.
  `travel = base + (column length - 1 - row) * 16 + (column === 0 ? 18 : -18)`.
- The previous commit's own claim of "0 card overlaps" was measured at rest
  only; the overlap only appears mid-drift, so rest-only checks miss it.

**Verification (actual, Playwright/chromium via bun):**
- 1920x1080, 1440x900, 1280x720, 1024x900, 390x844 at scroll progress
  0/0.15/0.35/0.6/0.85/1.05: 0 card-text coverage, 0 statement overlap,
  `scrollWidth === clientWidth` everywhere, 0 console/page errors.
- Statement `y` constant from p0.35 to p0.85 at every desktop size (e.g.
  1280x720: 200px throughout) then lifts and hits opacity 0 at p1.05.
- Card `y` decreases monotonically at every viewport.
- Reduced motion (1440x900): all six cards `transform: none`, `position:
  static`, sticky wrapper `position: static`, stage 1075px not 280vh, no
  overflow.
- Mobile 390x844: all six cards `position: static`, single column, 350px wide,
  no overflow.
- `bun run lint` 0 (0 warnings), `bun run build` 0 (579.12 kB chunk, pre-existing
  size warning), `bun run check:contrast` all pass.


## 2026-12-05 — Six cards scroll past a still statement

**Status:** Committed and pushed (`0a9722e`, branch `main`).

- Finished the landing "why" section animation that was left half-done when the
  session was interrupted. Behaviour now matches the request: the statement
  stays put in the middle, the six translucent cards scroll upward past it at
  different speeds, and the statement lifts away at the end of the scroll.
- The user's last complaint was "the text comes first, not together with the
  boxes" — the reveal is now a single `fromTo` on the whole composition
  (statement + all six cards), so nothing arrives ahead of anything else.
- Card positions are measured at runtime (two columns, gap enforced, column
  pulled up if it does not fit) instead of fixed pixel offsets. A
  `ResizeObserver` re-places the cards when the webfont lands or the viewport
  changes.
- Cards lost the `lg:min-h-[250px]` floor and gained tighter padding so three
  of them fit a 720px-tall stage without touching.
- `prefers-reduced-motion` now falls back to the static card grid (the absolute
  positioning is `motion-safe:`-gated), which previously would have piled all
  six cards on top of each other.

**Verification (actual):**
- 1920x1080, 1440x900, 1280x720, 1024x768, 390x844: 0 card-card overlaps, 0
  cards off-stage at rest, 0 horizontal overflow, 0 console errors.
- Statement `y` constant from p00 to p75 at every desktop size; card `y`
  decreases monotonically; statement opacity 0 at p100 (last scroll).
- Entrance measured while stepping through the trigger: inner opacity
  0.26 -> 0.70 -> 0.99 -> 1.00 with text and cards fading as one unit.
- Reduced motion (1440/1024/390): static 2-column grid, no overlaps.
- `bun run lint` 0, `bun run build` 0, `bun run check:contrast` all pass.
- Check scripts (temporary, deleted after use):
  `frontend/node_modules/.why-check.mjs`, `.why-entrance.mjs`,
  `.why-reduced.mjs`; screenshots in `/tmp/opencode/why-*.png`.


## 2026-12-05 — Four translucent statement cards

**Status:** Applied, committing now.

- Restored the four capability cards as translucent violet-glass panels around
  the "Why Greywatch exists" statement (icon badge top, title + body bottom,
  `border-white/10`, violet gradient fill, backdrop blur).
- Layout: at >=1280px a 3-column grid with two staggered cards either side of
  the centred statement; below that the statement first and the cards in a
  2-column (>=640px) / 1-column grid.
- Copy/icon set is the earlier accurate feature list (pipeline, detection,
  triage/resolve, collector health) — no new capability claims.

**Verification (actual):**
- 1440: section 844px, cards 336px wide, 3-column layout.
- 1280: cards 256px, 3-column layout.
- 1024: statement on top, 2x2 cards (460px wide).
- 390: statement then single-column cards (350px).
- No overflow at any size; 0 console errors; lint 0; build 0; contrast pass.


## 2026-12-05 — Removed "How it works" section

**Status:** Applied, committing now.

- Deleted the `#architecture` section ("How it works." + the 4 workflow cards)
  and the now-unused `WORKFLOW` constant.
- Landing is now exactly two sections: `#top` (hero + scrolling preview) and
  `#why` (centred statement), then the footer.

**Verification (actual):**
- DOM sections are exactly `top`, `why`; "How it works" text absent.
- No console errors; doc width 1440 (no overflow); lint 0; build 0; contrast pass.


## 2026-12-05 — Removed the "Telemetry from the host and the wire" section

**Status:** Applied, committing now.

- Deleted the Integrations section (`#integrations`) in full, including the
  systemd journal / Suricata EVE JSON cards, and dropped the now-unused
  `INTEGRATIONS` constant.
- Landing now has three sections: `#top` (hero + preview), `#why`, and
  `#architecture` ("How it works"), followed by the footer.

**Verification (actual):**
- `#integrations` no longer in the DOM; the "Telemetry from the host…" text is
  gone; sections are exactly top/why/architecture.
- No console errors; doc width 1440 (no overflow); lint 0; build 0; contrast pass.


## 2026-12-05 — Landing lower sections on a uniform black background

**Status:** Applied, committing now.

- Removed the `bg-[#0c1014]` band and `border-y` from the Integrations section and
  the `bg-[#0c1014]` band from the footer, so every section below the hero sits
  on the page background (`#08080b`). Card surfaces keep their own `bg-card`.

**Verification (actual):**
- Computed backgrounds: body `rgb(8,8,11)`; `#why`, `#integrations`,
  `#architecture`, `footer` all transparent → black.
- No horizontal overflow at 1440; 0 console errors; lint 0; build 0; contrast pass.


## 2026-12-05 — "Why Greywatch exists" statement section

**Status:** Applied, committing now.

- Replaced the four-card "A focused console for Linux detection and response."
  block with a centred statement band matching the reference site's layout:
  pill label "Why Greywatch exists", large centred headline
  "Logs tell you what happened. Not why it matters.", and a centred paragraph.
- Background is the standard page background (`#08080b`) — same as the
  surrounding sections, no violet band.
- Removed the now-unused `FEATURES` array, its icon imports, and
  `SpotlightCard` import.

**Verification (actual):**
- 1440x900: headline 58px / 2 lines, body 21px; section 676px tall.
- 1280x720: 58px / 2 lines, body 19.2px; no overflow.
- 390x844: 32px / 3 lines, body 16px; no overflow.
- 0 console errors; `bun run lint` 0; `bun run build` 0; contrast passes.


## 2026-12-05 — Landing hero + scroll-zoom matched to the Orchid reference

**Status:** Applied, committing now.

- Compared the landing at 1280x720 against the Orchid Security reference
  (`/home/ry3k/2026-12-05 18-25-31.mp4`): reference headline ~32px with ~36px
  lines in a narrow centred column, a ~100px nav→headline gap, and the preview
  card top at ~66.5% of the fold. Ours had a 64px headline and the card at
  ~81% at 1280x720.
- Hero type/rhythm (`features/landing/LandingPage.jsx`):
  - Headline → `clamp(30px, 3.6vw, 44px)` (was `clamp(38px, 6vw, 64px)`),
    `leading-[1.12]`, `max-w-[840px]`. Removed `text-balance` and split the two
    sentences into block spans so line 1 = statement, line 2 = accent payoff at
    every width (it previously broke mid-sentence, e.g. "trying / the door").
  - Subhead → 16px / `max-w-[600px]` (was 17px / 640px).
  - Top padding `pt-28 lg:pt-36`; subhead→stage gap `mt-20`.
- Preview zoom: scale `0.72 → 1.06` (was `0.78 → 1.04`) with a `power1.inOut`
  ease (was linear) so the growth accelerates and settles; stage
  `180vh → 200vh`; the ScrollTrigger leaves a `12vh` hold at full size before
  the card unpins. `transformOrigin: '50% 20%'` so the reduced card rests near
  two-thirds down the fold instead of being pushed low by a centred transform.
- Kept: the top-right GitHub / Log in header (no hero CTA row), the real
  dashboard screenshot with the "SAMPLE PREVIEW" label, and a static full-size
  preview on mobile and under `prefers-reduced-motion`.

**Verification (actual, Playwright chromium):**
- 1440x1000: preview 920px at rest → 1354px (scale 1.06) and holds; no overflow
  (`scrollWidth 1440 == clientWidth 1440`); 0 console errors.
- 1280x720: 863px → 1270px and holds; resting card top 480px (66.7% of the fold).
- 1024x900: 678px → 996px and holds; no overflow; 0 console errors.
- 390x844: preview static 348px, no zoom; document scrollWidth 390.
- Reduced motion (1440x1000 and 390x844): static full-size, no zoom/transform.
- `bun run lint` exit 0 (no warnings); `bun run build` exit 0; contrast script
  passes (5.43 / 5.86 / 7.68 : 1).
- Pre-existing and unchanged: at 390px `body.scrollWidth` reads 410 while the
  entrance animation is still pending on the two Integrations cards (they start
  translated 40px by `AnimatedContent`); it is clipped by `overflow-x: clip` and
  settles to 390 (document `scrollWidth` stays 390 — no scrollable overflow).

## 2026-12-05 — Landing uses the dashboard font (Montserrat + DM Mono)

**Status:** Applied, committing now.

- Global `--font-sans` is now `Montserrat` (with `Inter Tight` kept as fallback)
  and `--font-mono` is `DM Mono`, matching the dashboard theme exactly.
- Removed the now-redundant `Inter Tight` Google Fonts request from
  `frontend/index.html`.

**Verification (actual):**
- `document.fonts.check('16px Montserrat')` true; body/h1 computed family
  resolves to Montserrat at 1440/1920/1024/390.
- No console errors, no horizontal overflow at any of those sizes.
- `bun run lint` 0; `bun run build` 0; contrast script passes.


## 2026-12-05 — Scroll-scrubbed dashboard preview (grow then shrink)

**Status:** Applied, uncommitted at the time of writing.

- Landing preview now pins below the top edge on desktop (>=1024px, motion-safe)
  and is scrubbed by ScrollTrigger against a 180vh stage: scale 0.78 → 1.04
  (the earlier 0.6/0.8 range +30%), then holds (no shrink phase). The trigger
  spans the pinned range exactly. Mobile and reduced-motion keep the static,
  full-size card.
- Preview max width raised 1160 → 1240 so the growth phase reads as near
  full-bleed at 1440.
- `html, body` changed from `overflow-x: hidden` to `overflow-x: clip`: the
  hidden value made the body a scroll container and silently broke
  `position: sticky` for descendants. Clip keeps horizontal overflow contained.
- Hero section no longer uses `overflow-hidden` (it also breaks sticky); the
  absolute ASCII background wrapper carries `overflow-hidden` instead.

**Verification (actual):**
- 1440x1000: scale 0.78 at load (967px wide) → 1.04 at scroll ~1150 (1290px
  wide), then constant; the card unpins and scrolls away at 1.04.
- 1024x900: sticky + scale work, no horizontal overflow.
- 390x844: static preview, no transform, no overflow.
- Reduced motion: static (motion-safe variants off).
- Dashboard routes at 1024 and 1440: no document overflow, no console errors.
- `bun run lint` → 0; `bun run build` → 0; contrast script passes.


## 2026-12-05 — Landing page: real dashboard preview, new hero, purple backdrop

**Status:** Applied, uncommitted at the time of writing (commit pending).

- Replaced the hand-built green sample mock in `features/landing/SocPreview.jsx`
  with a framed screenshot of the real dashboard on sample telemetry
  (`frontend/public/dashboard-preview.webp`, 2880×2264, ~239 KB, captured from
  the seeded demo at 2× DPR). The "SAMPLE PREVIEW / sample telemetry" caption is
  kept; no live data is implied.
- Hero headline is now "Someone is always trying the door. See when they do."
  with the second sentence in the accent violet; page meta description updated
  to match. The "Open-source · Linux · FastAPI + React" pill above the headline
  was removed on request, and the two hero CTAs were replaced by a top-right
  header (GitHub link + violet Log in → `/dashboard`).
- Readability: added a radial focus scrim over the ASCII field and raised the
  hero paragraph to `text-text-primary/85`.
- Note: the global unlayered `button { background: transparent; color: inherit }`
  reset beats Tailwind utilities on `<button>` (unlayered > layered), so
  utility-styled buttons must be `<a>` (as the Log in link now is).
- GradientASCII hero backdrop palette converted from green
  (`#04140c/#0d3d2a/#10b981/#34d399/#a3e635`) to violet/fuchsia
  (`#0b0518/#2e1065/#7c3aed/#a78bfa/#f0abfc`) to match the dashboard accent.

**Verification (actual):**
- `bun run lint` → 0; `bun run build` → 0; contrast script passes.
- Playwright 1440×1000 and 390×844: headline wraps cleanly, no horizontal
  overflow, no console errors.
- Screenshot asset copied into `dist/`.


## 2026-12-05 — Dashboard typography: Montserrat + larger scale

**Status:** Committed as `eaf5558` and pushed to `origin/main` on 2026-12-05
(commit author `AnuragR3k <anuragrag9890@gmail.com>`). Lint/build/contrast pass;
verified against the fake-data demo stack.

- Dashboard sans face is now **Montserrat** (Google Fonts, weights 300–700);
  `.gw-app` token updated and the Inter Tight fallback retained. The landing
  page is unchanged and still uses Inter Tight. Data columns keep DM Mono for
  tabular alignment; SVG chart/gauge/donut labels were switched from DM Sans /
  Inter Tight to Montserrat.
- Type scale raised roughly +2px across all dashboard surfaces:
  10→12, 11→13, 12→14, 13→15, 14→16, headings 25/27→28/30, KPI 36→40,
  signal 44→48. `text-xs`/`text-sm` replaced by 14px/16px equivalents.
- Layout follow-ups required by the larger type: heatmap row labels became
  single-line `Mon 30`, time-of-day labels stack the range below the name below
  `xl`, heatmap peak line wraps by item; fixed widths widened for the feed clock
  and triage severity label; Alerts/Incidents filter widths fixed so the toolbar
  no longer wraps into full-width inputs; empty/error descriptions widened to
  `max-w-md`; Settings label/value row wraps.

**Verification (actual):**
- `bun run lint` → 0; `bun run build` → 0; contrast script → all pass.
- Playwright 1440×1080, 1024×900, 1280×800, 768×1024, 390×844: no console/page
  errors and no horizontal document overflow on any dashboard route.
- Montserrat reported loaded (`document.fonts.check('16px Montserrat')`).
- Drill-downs re-verified: heatmap → Events window, severity → Alerts high,
  signal IP → Alerts `source_ip`, event mix → Events type, chart peak → Events.

**Notes:** Demo remains on `http://127.0.0.1:5174/#/dashboard` (fake DB on :8001);
real backend on :8000 and main Vite on :5173 untouched.


## 2026-12-05 — Dashboard redesign handoff applied

**Status:** Applied; shipped in `eaf5558` together with the typography update.
Frontend lint/build/contrast pass; runtime verified with a seeded temporary
database.

- Applied all 35 files from `/home/ry3k/Downloads/greywatch-dashboard-handoff/files/`
  (dark graphite/violet top-nav dashboard, DM Sans/DM Mono scoped to `.gw-app`).
- Removed `frontend/src/components/layout/Sidebar.jsx`,
  `features/overview/RecentAlerts.jsx`, `features/overview/RecentEvents.jsx` as
  instructed.
- Preserved the pre-existing uncommitted Agents work: re-added
  `AgentsPage` import and `/dashboard/agents` route to `app/Dashboard.jsx`.
- Fixed top-bar open-alert badge to use the server-side open total
  (`useAlerts({ status: 'open', limit: 1 }).total`) instead of filtering one
  page of 100 rows (was 57 vs 81).
- Alerts page count now shows the client-filtered count (`41 matching of 133`)
  instead of the unfiltered total when a severity/source/search filter is active.

**Verification (actual):**
- `bun run lint` → 0.
- `bun run build` → 0 (2288 modules; chunk-size warning only).
- `bun scripts/check-contrast.mjs` → all pass.
- Playwright at 1440×1080 and 1024×900: no console errors, no horizontal overflow.
- All routes render: overview, alerts, incidents, events, journal, suricata,
  agents, settings.
- Drill-downs verified against seeded data: heatmap cell → Events window chip,
  triage severity → Alerts `status=open&severity=high`, event mix → Events type,
  signal IP → Alerts `source_ip`, chart peak → Events hour.

**Notes:** Handoff backup at
`/tmp/opencode/handoff-backup/frontend-src-20261205-150232.tar.gz`. Fake-data
demo: `/tmp/opencode/handoff-demo/greywatch.db` (737 events, 32 alerts: 22 open
/ 10 resolved), backend on :8001, demo Vite on **:5174** using the untracked
`frontend/vite.demo.config.js` proxy. The real dev backend remains on :8000
with the untouched DB; main Vite dev server on :5173. Start the demo with:

```
GREYWATCH_DB=/tmp/opencode/handoff-demo/greywatch.db python3 -m uvicorn backend.app.main:app --port 8001
cd frontend && bunx vite --config vite.demo.config.js
```


> Session-memory snapshot. The canonical verified project document is
> `docs/PROJECT_STATE.md`; this file records the most recent agent tasks.

- **Date:** 2026-11-09
- **Branch:** `main`
- **Base commit:** `3f23135` (Merge pull request #11 from AnuragR3k/feat/migration-startup-integration)

## Objective

Perform a security-critical audit of Greywatch covering API auth/authz, agent/shared tokens, rate limiting, trusted proxies, body limits, audit-chain integrity, migrations, backups/restore, retention, and SQLite integrity. Produce `reports/AGENT2_SECURITY_AUDIT.md`, `reports/AGENT2_DATABASE_AUDIT.md`, and `reports/AGENT2_FINDINGS.md` with severity, code references, attack scenarios, impact, reproduction, remediation, test evidence, and release-blocker determination. Implement isolated, justified security fixes with regression tests, without overlapping Agent 1's backend work.

## Status

Complete for this audit's scope. Post-repair suite is green (1023 passed). Reports written. No commits yet; the worktree is left for human review.

## Completed Work

### Security Audit & Fixes (Agent 2)

**Baseline (verified 2026-11-09 on `3f23135`):** `python3 -m pytest backend/tests -q` → **11 failed, 1011 passed, 240 warnings**. All 11 failures were `NameError: _create_legacy_ready_db` in `test_startup_integration.py`.

**Post-repair (2026-11-09):** `python3 -m pytest backend/tests -q` → **1023 passed, 240 warnings in 27.73s**

**Repair pass:** extracted `_create_legacy_ready_db()` (Task 1); implemented the real BAK-003 `mkstemp` pre-copy, which had previously been misclaimed as fixed (Task 2); replaced the misleading rollback test with an injected-failure test that asserts a true rollback (Task 3).

---

#### Category 1: Backup & Restore Integrity (BAK-*)

| ID | Finding | Status |
|----|---------|--------|
| BAK-001 | Hardlink restore data loss | FIXED |
| BAK-002 | WAL-mode backup restore loses committed frames | FIXED |
| BAK-003 | Pre-restore copy readable by local users | FIXED |
| BAK-004 | Restore rollback overwrites live DB with failed pre-copy | FIXED |
| BAK-005 | Restore does not verify service stopped | DOCUMENTED |
| BAK-006 | Preflight accepts unrelated SQLite database | FIXED |

#### Category 2: Authentication & Cryptographic Boundaries (AUTH-*)

| ID | Finding | Status |
|----|---------|--------|
| AUTH-001 | Malformed per-agent rate config crashes startup | FIXED |
| AUTH-002 | Unbounded PBKDF2 iterations in stored hash | FIXED |
| AUTH-003 | Pre-auth identity spoofing via loopback trust | REPORT-ONLY |
| AUTH-004 | Pre-auth limiter thread safety | FIXED |

#### Category 3: Audit Chain Integrity (AUD-*)

| ID | Finding | Status |
|----|---------|--------|
| AUD-001 | Unkeyed SHA-256 chain allows full rewrite | REPORT-ONLY |
| AUD-002 | Best-effort auth-failure audit may drop events | REPORT-ONLY |

#### Category 4: Migration & Bootstrap (MIG-*)

| ID | Finding | Status |
|----|---------|--------|
| MIG-001 | Fresh-DB bootstrap fails with default config | **FIXED (was CRITICAL release-blocker)** |
| MIG-002 | Ledger NULL name constraint enforcement | TEST FIX |

#### Category 5: Retention & Data Loss (RET-*)

| ID | Finding | Status |
|----|---------|--------|
| RET-001 | Retention incident race | NOT A FINDING (FK protects) |
| RET-002 | Retention requires manual scheduling | DOCUMENTED |

---

### Key Fixes Implemented

#### `scripts/gw_db_backup.py`
- Reject backup hardlink/symlink destination via `os.path.samefile()`
- Stage restore via `_online_copy()` (WAL-safe, uses SQLite backup API)
- Create pre-copy at `0600` from creation with `mkstemp()`, copy into it with `_online_copy()`, then atomically publish with `os.replace()`
- Guard rollback so only verified pre-copy can replace live DB
- Cleanup helpers for sidecars

#### `backend/app/backup_preflight.py`
- `_check_backup_provenance()` — schema comparison (core tables must match)
- Skip provenance check for fresh/empty live DB

#### `backend/app/migrations/runner.py`
- Exempt `DatabaseState.FRESH` from backup preflight (fixes bootstrap)
- Other states (`LEDGER_ONLY`, `PENDING`, `LEGACY_READY`) still require backup

#### `backend/app/agents.py`
- `_env_positive_int()` / `_env_positive_float()` — safe env parsing, fail closed
- `MAX_KEY_HASH_ITERATIONS = 10_000_000` ceiling in `_verify_key()`
- Catch `OverflowError` from platform PBKDF2 limit

#### `backend/app/main.py`
- Added `threading.Lock` to `PreAuthAgentRateLimitMiddleware` bucket store

#### Regression Tests Added
- `backend/tests/test_db_backup.py`: 1 new test (`test_pre_restore_copy_is_0600_at_creation`, BAK-003); existing restore tests unchanged
- `backend/tests/test_backup_preflight.py`: 2 new FRESH-exemption tests plus LEGACY_READY fixture updates
- `backend/tests/test_agent_rate_limit.py`: 1 new test (malformed config)
- `backend/tests/test_auth_threadpool.py`: 1 new test (PBKDF2 iteration ceiling)
- `backend/tests/test_startup_integration.py`: fixtures updated to use `LEGACY_READY`; 1 new FRESH-exemption test; misleading rollback test rewritten as a real injected-failure test

#### Documentation Updated
- `docs/DEPLOYMENT.md`: Backup/restore requirements, retention scheduling, synchronous=NORMAL trade-off
- `docs/MIGRATION_RUNNER.md`: FRESH exemption, backup policy
- `backend/.env.example`: Clarified backup dir requirement for non-fresh DBs

---

### Isolated Probe Verification

All fixes verified with adversarial probes in `/tmp/opencode/gw-audit/`:

- `probe_hardlink.py` — hardlink restore correctly rejected, live DB retains `wal-value`
- `probe_walbackup3.py` — WAL backup verified, main file contains `wal-value` after checkpoint
- `probe_precopy.py` — simulated disk-full during pre-copy leaves live DB untouched (not overwritten with invalid pre-copy)

---

### Reports Produced

- `reports/AGENT2_SECURITY_AUDIT.md` — Full security audit with executive summary, all findings, fix summary, test evidence
- `reports/AGENT2_DATABASE_AUDIT.md` — Database-layer integrity audit (migrations, backup/restore, FK, WAL, schema, concurrency)
- `reports/AGENT2_FINDINGS.md` — Structured findings register with all 16 entries (ID, severity, status, component, attack scenario, impact, root cause, reproduction, remediation, test evidence, release blocker)

---

## Verification

- Full backend test suite: `python3 -m pytest backend/tests -q` → **1023 passed, 240 warnings in 27.73s**
- Security-focused suites: `test_db_backup.py`, `test_backup_preflight.py`, `test_agent_rate_limit.py`, `test_auth_threadpool.py`, `test_preauth_rate_limit.py` → **116 passed, 1 warning**
- Startup integration: `test_startup_integration.py` → **41 passed, 1 warning**
- `git diff --check` → clean
- No credentials/secrets in reports
- No security controls weakened to make tests pass
- No migration history changed without explicit justification
- No frontend or detection modules modified

---

## Known Issues / Blockers

- No release blockers within this audit's scope; the full suite is green.
- Open Agent 1 follow-ups outside this fix set: AUTH-002 per-agent bucket eviction, API-001/002/004, DB-002, MIG-003, RL-001.
- BAK-003 was initially misclaimed as fixed; it is now actually implemented and covered by a regression test.

---

## Next Concrete Action

1. Review the three audit reports and diff
2. If approved, commit the intended files:
   - `scripts/gw_db_backup.py`
   - `backend/app/backup_preflight.py`
   - `backend/app/migrations/runner.py`
   - `backend/app/agents.py`
   - `backend/app/main.py`
   - `backend/tests/test_db_backup.py`
   - `backend/tests/test_backup_preflight.py`
   - `backend/tests/test_agent_rate_limit.py`
   - `backend/tests/test_auth_threadpool.py`
   - `backend/tests/test_startup_integration.py`
   - `docs/DEPLOYMENT.md`
   - `docs/MIGRATION_RUNNER.md`
   - `backend/.env.example`
   - `reports/AGENT2_SECURITY_AUDIT.md`
   - `reports/AGENT2_DATABASE_AUDIT.md`
   - `reports/AGENT2_FINDINGS.md`
   - `memory/PROJECT_STATE.md`
   - `memory/AGENT_LOG.md`
3. Do not commit pre-existing audit reports (`AGENT1_*`, `AUDIT_REPORT.md`, etc.) or unrelated modified files