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
