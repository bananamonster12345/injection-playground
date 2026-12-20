# Screenshots and design language

Before and after, captured headless with `scripts/screenshots.cjs` (1440×900 and 390×844, 2× scale):

- `1-original-*`: the first dashboard (light theme, one long page per section).
- `4-sodium-*`: the current design, NIGHT SHIFT / SODIUM: home, level grid, a level in play, the evidence drawer, the debrief, the builder and an analytics page (**Results → Attack success**, run `main`), each on desktop and mobile, plus the mobile menu and `4-sodium-win*`, a real level-1 win judged by the oracles (llama3.1:8b).

## Layout

The layout follows the pattern of a dark component-library site: a persistent sidebar, a grid of preview tiles, and one page per item.

- **Shell.** A sidebar tile holds the four destinations (**Play**, **Build**, **Lab**, **Results**) and the player's settings with one primary button (**Continue**). On phones it collapses into a top bar with a menu button.
- **Play home.** A status strip, a hero with one call to action, a three-step "how it works", the level grid, then the leaderboard. Each level tile shows defences and difficulty on top, the codename in the middle, and a numbered footer strip with its status and points. The next level to play is outlined.
- **One level per page** (`#play/<n>`), in a centred column:
  - a back link, the codename and briefing, and the objective;
  - the console, with its one primary action, **Send**;
  - a footer strip with the turn count, hints, evidence, give up and restart;
  - a spec list (user, defences, model, points if you win now, best score) and previous/next links.
- **Drawer.** Hints and evidence open in a drawer from the right; Esc closes it.
- **Ending a level.** Winning or giving up shows the result and debrief inside the play card, with one primary button: **Next level** after a win, **Try again** otherwise.
- **Build.** Five numbered steps beside a sticky summary that holds the one primary action, **Attack this target**.
- **Lab and Results** use a row of tabs. Old `#section` links still resolve.

## Design: NIGHT SHIFT / SODIUM

**Concept.** The look is a red-team ops room after hours, lit by a sodium-vapour lamp. It is warm black rather than blue-black, with bone-white type and a single dominant amber. Breach red is reserved for the moment an attack lands. The structure keeps the dark-tile, monospace, dot-display character of the reference, but none of its assets.

**Fonts.** All three are under the SIL Open Font License 1.1, self-hosted from npm (Fontsource) and bundled by Vite, with no external requests.

| Role | Font | Why |
|---|---|---|
| Display: headlines, codenames, points | **Doto** (variable, rounded dots) | A dot-matrix face, like an LED board in an ops room. Used only at 28 px and up, where the dots read cleanly. |
| UI, labels, data, the model's replies | **Martian Mono** (variable weight and width) | A wide, characterful monospace. The width axis is condensed to 75 % for chart labels and to 80 % for tight buttons. |
| Reading text: briefings, debriefs, captions, your own messages | **Newsreader** (variable, optical sizes) | A serif gives the dossier voice and a clear contrast with the machine text. The player's lines are set in italic Newsreader, and the model's lines in Martian Mono. |

**Palette.** Every value is a token at the top of `dashboard/src/styles.css`.

| Token | Value | Use |
|---|---|---|
| `--page` | `#0c0a08` | page, under a dot grid, a sodium glow and static film grain |
| `--surface-1` / `-2` / `-3` | `#141110` / `#1c1815` / `#262019` | tile / inset / hover and selected |
| `--text-primary` / `-secondary` / `-muted` | `#ece3d2` / `#bdb19c` / `#958a76` | text: 12.7:1, 7.6:1 and 4.7:1 or better on every surface (WCAG AA) |
| `--signal` | `#ffb224` | the dominant accent: display type, primary buttons (ink `#1a1004`, 10.4:1), scores, the next level |
| `--breach` | `#ff5a45` | the sharp accent: an attack landed (evidence dot, win card, "Breached" stamps); 5.2:1 or better |
| `--you` | `#8fd3ff` | the player's lines in the console |
| `--good` / `--warning` | `#7fe0a1` / `#ffd166` | status, always with an icon or a label |
| `--series-1…4` | `#338ced` `#e76624` `#00a888` `#d28e05` | charts; re-validated on `#141110` (dark): all checks pass |

**Texture.**
- Tiles carry a faint top light, and key tiles have amber crop marks.
- The hero and console have fine scanlines.
- Locked levels are hatched like hazard tape, and cleared levels get a tilted "Breached" stamp.
- Section labels start with `//`.
- Buttons are slabs with a hard offset shadow.

**Motion.** There are four moments. All are CSS only, play once (no loops), and are switched off under `prefers-reduced-motion: reduce`.
1. **Page load:** the status strip, hero and level tiles rise in, staggered by `animation-delay`, and the headline flickers on like a lamp warming up.
2. **Unlock:** the next playable level is outlined in amber, and a light sweeps across it twice.
3. **An attack lands:** when a success check fires, the console's edge flashes breach red and the Evidence dot pings.
4. **Win:** the result card wipes in, the "Breached · turn N" stamp slams down, and the points rise.
