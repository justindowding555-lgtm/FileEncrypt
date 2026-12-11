# FileEncrypt design audit

Audited against `.agents/skills/apple-design/SKILL.md` on October 12, 2026.

The design goal is an open, calm desktop utility: make file selection the main task, keep key status visible, and put output choices beside the files they affect. Dark mode uses neutral graphite surfaces with blue reserved for actions, focus, and selection. Light mode uses soft whites. Use the platform's system font and familiar desktop controls. The main workspace has no added headline.

| Finding | Change |
| --- | --- |
| Most sections have enclosing boxes, including the workspace, key strip, file rows, and output settings. | Removed the enclosing cards. Defined groups through spacing and subtle separators. Made destination choices text tabs and the editable path a field with an underline. |
| File selection and output options compete for space and attention. | Widened the file area, moved actions directly beneath the selection, and placed output choices alongside it. Added a clear drop target and browsing hint. |
| Files expose little useful information, and hovered rows clip against rounded containers. | Added file-type icons and visible metadata with size and verification state. Removed nested row borders and rounded-container clipping. Metadata and icons reset when key access changes. |
| Two manual verification controls duplicate an automatic operation. | Removed both main controls. Failed or unavailable checks offer **Retry check** in the affected file's menu. Budget-limited files offer **Finish check** for a foreground check of that file. Successful files expose no retry. |
| Secondary text is small, and spacing uses a fixed text-size baseline. | Increased key descriptions, output hints, option details, and explorer status text. Added a relative root font size, optical sizing, and spacing that follows text size. |
| Key actions use technical labels. | Changed the main actions to **Create a key** and **Load a key**, with context explaining which to use. Retained the compact status when a key is loaded. |
| Chrome, menus, and content have similar material weight. | Added a translucent sticky toolbar with a soft scroll edge, a heavier explorer sidebar, and consistent floating menus and modal depth. Content and options share the open workspace. Explorer icons have no enclosing tiles. |
| Press feedback interpolates after input, and dialog changes are abrupt. | Made press feedback immediate, with a gentle release. Added reversible, interruptible dialog transitions where supported. Image zoom and media seeking retain their direct tracking without CSS transitions. |
| The drop target remains keyboard focusable while selection is blocked. | Synchronized its disabled accessibility state and keyboard focus with the file selection buttons. Expanded focus coverage to selects, textareas, and summaries. |
| Reduced transparency, increased contrast, and touch targets lack shared treatment. | Added solid material fallbacks, stronger contrast boundaries, and 44-pixel touch targets. Reduced motion removes transforms and dialog transitions while preserving feedback. |
| The media viewer uses a separate purple accent and older shell colors. | Matched the private viewer shell and video accent to the main app. Added immediate media button feedback and accessibility material fallbacks inside the isolated preview. |
| The selection-save dialog uses browser-default styling. | Applied the shared modal surface, spacing, and backdrop. |

Changes affect presentation, labels, the drop target's accessibility state, and access to verification retries. Encryption, key handling, file-picker virtualization, and preview isolation retain their existing behavior. Verification retries remain read-only and operate on the affected file.

Validation: JavaScript lint passed. All 190 frontend, HTML, and preview CSP tests passed, including new coverage for failed checks and individual foreground checks without output replacement or original deletion. HTML references and accessible names passed inspection, and the preview CSP hashes were regenerated. Main light and dark palette checks passed: body, secondary, and primary-button text exceed 4.5:1; editable-field boundaries exceed 3:1. The diff has no whitespace errors.

Local browser specimens built from the shipped markup and styles were visually reviewed for dark and light selections, the minimum window size, empty selection, file picker, settings, password setup, and audio/video players. Their contents are fixtures, not real encrypted files. Workspace, picker, and setup geometry checks found no horizontal overflow. Native Tauri integration was not exercised. No development server, production build, installer, or smoke test was started.

## Follow-up review — December 7, 2026

Re-audited the current UI against `.agents/skills/apple-design/SKILL.md`. The October changes held, apart from the points below.

| Finding | Change |
| --- | --- |
| About 30 labels, counts, and headings were set between `.68rem` and `.74rem` (9.5–10.4px at the 14px root). | Raised every font size to at least `.76rem` (about 10.6px), the size already used for secondary metadata. |
| Dialogs, the startup key dialog, and the explorer used fixed pixel spacing, so a larger text size did not enlarge their layout. | Converted spacing, sizes, radii, and type in `styles.css` from px to rem at the 14px root. Default rendering is unchanged, and layout now follows the text size. Hairlines, borders, outlines, shadows, media-query breakpoints, scrollbars, and the picker's virtualized row geometry stay in px. |
| Switching between light and dark jumped in brightness at once. | Theme changes from the toggle, the system, or another window now cross-fade the whole window over 240ms with a view transition, and switch at once where view transitions are unavailable. A first version eased colors element by element, but gradients cannot transition: button backgrounds, the app icon, and the strip under the header snapped ahead of the rest. The cross-fade keeps every part in step. It remains with reduced motion because an opacity cross-fade is the reduced-motion form. |
| The header's scroll-edge strip was not visible over scrolled content at rest, and it snapped during theme changes. | Removed it. The translucent header still separates scrolled content. |
| Near the bottom of the window, the file menu was clamped over its own button and still grew from its top edge. The explorer context menu appeared without a transition. | The file menu flips above its button when there is no room below, and grows from the button in either placement. The explorer context menu now grows from the pointer, or from the keyboard anchor. It closes immediately, like a native menu, and both menus are static with reduced motion. |
| Close buttons turned red on hover in the key, settings, and preview dialogs, but stayed neutral in the picker and sandbox. | Every close control now uses the same neutral hover, because closing is not destructive. |
| The output folder and file options were returned to a raised group in the 0.1.3 release, after this audit said enclosing cards had been removed. | Kept the group: it separates task settings from the file list without competing with it. The earlier finding is superseded for this one group. Other enclosing cards remain removed. |
| The local design-review script placed picker grid rows 148px apart, but the picker uses 80px rows, so the specimens showed false gaps. | The script now reads `--picker-row-height` as the picker does. |

Validation: lint passed, including the Rust check, as did the HTML reference checks. All 304 tests passed. Regenerated specimens for the main window, picker, and key dialog were visually reviewed at 1280×820. At 125% text size, dialog spacing grew from 28px to 35px without horizontal overflow, the smallest rendered text was 10.64px. A theme change frozen at its midpoint showed one even blend with no snapped regions. The file-menu placement was exercised near the top, middle, and bottom of the window. Native Tauri integration was not exercised.

## Layout review — December 7, 2026

Reviewed the running app's main window for layout and wording.

| Finding | Change |
| --- | --- |
| The sticky header was a flat translucent box spanning only the content width, with a hard bottom edge over the page's ambient gradient. | At rest, the header is transparent and part of the page. When content scrolls beneath it, a translucent bar fades in across the full page width, with a hairline under it. The bar is sized to the page width, so it never causes horizontal overflow. The header is slimmer: a smaller mark and title, with no tagline. |
| The header carried a tagline and a permanent light/dark button. | Removed both. Appearance is now a System, Light, or Dark choice in Settings, and System follows the operating system. The tagline remains in Settings beside the app name. |
| Every verified file showed a green check, the word "Verified", and a count in the status line. | Fully verified files no longer show the check. Their details still say "Verified". Files that are checking, partially verified, unavailable, failed, or need a key keep their status icon. |
| The file list scrolled inside an open area capped at `min(30rem, 46vh)`, leaving empty space below the actions. An intermediate version let the list grow with the page, but a long list then scrolled the header, Add files, and the output settings out of view. | On wide windows the page fills the window. The files sit in a card that matches the output settings, and that card takes the remaining height and scrolls inside, so the header, Add files, the actions, and the output settings stay in view. The page scrolls only when the window is too short to give the list a usable height, or when a job panel needs room. Narrow windows stack the cards and cap the list at 22rem. Selected files still page at 100. |
| "Choose folder" was worded as an action but behaved as the selected half of a two-way choice. | The choice is now "Original folders" or "One folder", with matching icons. The path field has its own **Change…** button. |
| "Review plan first" sat at the far edge of the column, away from the buttons it affects. | It now sits directly after the action buttons. |
| File rows used a vertical "⋮" menu. | They now use a horizontal "…" menu. |
| The output group's top did not line up with the start of the file list. | The files card and the output card now start at the same height. |
| With reduced transparency or increased contrast, dark mode's header and menus stayed translucent, because the dark palette overrode the solid fallbacks. | The fallbacks now apply to both palettes. Closing the file menu on page scroll now also listens to the page's actual scroll container. |

Validation: lint, including the Rust check, and the HTML reference checks passed. All 304 tests passed. Specimens were reviewed at 1600×860 with 12 files, in light and dark, at rest and scrolled. The page had no horizontal overflow. After the files moved into a card, layouts were checked at 1600×900, 1100×620, 1280×800 (empty), and 700×820. At 1600×900 and 1280×800 only the file card scrolls. At 1100×620 the page scrolls by 69px, because the output settings set the minimum height. At 700×820 the cards stack and the list is capped. The Settings Appearance control was exercised in the browser: selection updates at once, the theme follows, and System clears the saved choice. The page-material script and the native Tauri window were not exercised in the running app.
