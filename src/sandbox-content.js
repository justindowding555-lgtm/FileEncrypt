// scripts/build-csp.mjs hashes this exact stylesheet for the preview CSP.
const SANDBOX_IMAGE_ZOOMS = [25, 50, 75, 100, 125, 150, 200, 300, 400];
const SANDBOX_STYLE = "html{color-scheme:light dark;font-size:87.5%;font-optical-sizing:auto}body{margin:1.15rem;font:1rem/1.55 system-ui,sans-serif}[hidden]{display:none !important}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:1rem/1.6 ui-monospace,monospace}img,video{display:block;max-width:100%;max-height:85vh;margin:auto}" + `
  html[data-theme="light"]{color-scheme:light}html[data-theme="dark"]{color-scheme:dark}
  body[data-kind="image"]{height:100vh;margin:0;overflow:hidden;background:light-dark(#f4f6fb,#141415);-webkit-user-select:none;user-select:none}
  #preview-stage{height:100%;overflow:auto;outline-offset:-3px}
  .image-surface{display:flex;box-sizing:border-box;min-width:100%;min-height:100%;width:max-content;height:max-content;padding:24px}
  .image-surface img{flex:none;max-width:none;max-height:none;margin:auto;visibility:hidden;-webkit-user-drag:none}
  body[data-kind="audio"]{min-height:100vh;margin:0;display:grid;place-items:center;box-sizing:border-box;padding:24px;background:radial-gradient(ellipse at 50% 30%,light-dark(#5879e212,#00000000),transparent 65%),light-dark(#f4f6fb,#141415);color:light-dark(#253047,#f1f1f3);font:1rem/1.5 system-ui,sans-serif}
  .player{position:relative;box-sizing:border-box;width:min(500px,100%);min-width:0;padding:32px;border:1px solid light-dark(#dce2ee,#363638);border-radius:24px;background:linear-gradient(145deg,light-dark(#fff,#1d1d1f),light-dark(#fafbff,#1d1d1f));box-shadow:inset 0 1px 0 light-dark(#fff,#ffffff0d),0 24px 64px light-dark(#25345514,#060b1860)}
  .player:focus-visible{outline:2px solid light-dark(#5d7cba,#94b5f5);outline-offset:4px}
  .player audio{position:absolute;width:1px;height:1px;opacity:0;pointer-events:none}
  .player-heading{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px;color:light-dark(#686e78,#a0a5af)}
  .player-eyebrow{font-size:10px;font-weight:650;letter-spacing:.12em}
  .player-private{display:inline-flex;align-items:center;gap:5px;font-size:11px;white-space:nowrap}
  .player-private svg{width:13px;height:13px}
  .player-name{margin:0;font-size:22px;font-weight:600;letter-spacing:-.035em;line-height:1.4;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .player-art{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;box-sizing:border-box;height:clamp(130px,29vh,190px);margin:24px 0 20px;padding:18px 22px 30px;border:0;background:transparent;overflow:hidden}
  .player-art::before{position:absolute;left:22px;right:22px;top:calc(50% - 6px);height:1px;background:light-dark(#e3e5e8,#34373c);content:""}
  .player-wave{position:relative;display:block;width:100%;height:100%;max-height:112px;color:light-dark(#4662d2,#94baff);opacity:.5;transition:opacity 180ms ease}
  .player.is-playing .player-wave{opacity:1}
  .player-wave rect{fill:currentColor}
  .player-state{position:absolute;bottom:12px;display:flex;align-items:center;gap:6px;margin:0;color:light-dark(#686e78,#a0a5af);font-size:11px}
  .player-state::before{width:5px;height:5px;border-radius:50%;background:light-dark(#a0a5af,#686e78);content:""}
  .player.is-playing .player-state::before{background:light-dark(#287451,#81c7a1)}
  .player-help{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  .player-times{display:flex;justify-content:space-between;margin:0 2px 2px;color:light-dark(#686e78,#a0a5af);font-size:11px;font-variant-numeric:tabular-nums}
  .range{position:relative;display:grid;align-items:center;height:22px}
  .range-rail{position:absolute;left:7px;right:7px;height:4px;border-radius:999px;background:light-dark(#e3e5e8,#34373c);overflow:hidden;pointer-events:none}
  .range-buffer,.range-fill{position:absolute;left:0;top:0;bottom:0;width:0}
  .range-buffer{background:light-dark(#ced9ee,#465774)}
  .range-fill{background:light-dark(#4662d2,#94baff)}
  .range input{position:relative;z-index:1;width:100%;height:22px;margin:0;background:transparent;cursor:pointer;appearance:none}
  .range input::-webkit-slider-runnable-track{height:4px;background:transparent}
  .range input::-webkit-slider-thumb{-webkit-appearance:none;width:14px;height:14px;margin-top:-5px;border:0;border-radius:50%;background:light-dark(#343b48,#e9eaed);box-shadow:0 1px 3px #0005}
  .range input::-moz-range-track{height:4px;background:transparent;border:0}
  .range input::-moz-range-thumb{width:14px;height:14px;border:0;border-radius:50%;background:light-dark(#343b48,#e9eaed)}
  .range input:focus-visible{outline:2px solid light-dark(#5d7cba,#94b5f5);outline-offset:2px;border-radius:4px}
  .range input:focus-visible::-webkit-slider-thumb{box-shadow:0 0 0 3px light-dark(#5d7cba,#94b5f5)}
  .range input:disabled{cursor:default;opacity:.45}
  .player-controls{display:flex;align-items:center;justify-content:center;gap:20px;margin:16px 0 20px}
  .player button{appearance:none;padding:0;border:0;background:transparent;color:inherit;font:inherit;cursor:pointer}
  .player button:disabled{opacity:.35;cursor:default}
  .player button:focus-visible{outline:2px solid light-dark(#5d7cba,#94b5f5);outline-offset:3px}
  .player .player-skip{display:grid;place-items:center;width:40px;height:40px;border-radius:8px;color:light-dark(#686e78,#a0a5af)}
  .player-skip svg{width:26px;height:26px}
  .player-skip text{fill:currentColor;stroke:none;font:600 8px "Segoe UI",sans-serif}
  .player .player-skip:hover:not(:disabled){background:light-dark(#f8f9fa,#202326);color:inherit}
  .player .player-play{display:flex;align-items:center;justify-content:center;gap:10px;width:128px;height:48px;border:1px solid light-dark(#4662d2,#226bd4);border-radius:14px;background:light-dark(#4662d2,#226bd4);color:#fff;font-size:14px;font-weight:600;box-shadow:inset 0 1px 0 #ffffff24,0 4px 14px light-dark(#4662d224,#00000020);transition:background 160ms ease,transform 160ms ease}
  .player .player-play:hover{background:light-dark(#3854c6,#1c5fc4)}
  .player .player-play:active{transform:scale(.97);transition-duration:0s}
  .player button:active:not(:disabled){background:light-dark(#e0e3e8,#3a3e46)}
  .player .player-play:active:not(:disabled){background:light-dark(#3854c6,#1c5fc4)}
  .player-play svg{width:20px;height:20px;flex:none}
  .player-tools{display:flex;align-items:center;gap:8px;padding-top:12px;border-top:1px solid light-dark(#e3e5e8,#34373c)}
  .player .player-mute{display:grid;place-items:center;width:32px;height:32px;flex:none;border-radius:6px;color:light-dark(#686e78,#a0a5af)}
  .player .player-mute:hover{background:light-dark(#f8f9fa,#202326);color:inherit}
  .player-mute svg{width:18px;height:18px}
  .player-volume{flex:1;max-width:112px}
  .player-volume .range-rail{left:6px;right:6px;height:3px}
  .player-volume .range-fill{background:light-dark(#343b48,#e1e5ec)}
  .player-volume input::-webkit-slider-thumb{width:12px;height:12px;margin-top:-4.5px}
  .player-volume input::-moz-range-thumb{width:12px;height:12px}
  .player .player-rate{display:inline-flex;align-items:center;justify-content:center;min-width:48px;height:32px;margin-left:auto;padding:0 8px;border:1px solid light-dark(#e3e5e8,#34373c);border-radius:6px;font-size:11px;font-weight:600;font-variant-numeric:tabular-nums}
  .player .player-rate:hover{background:light-dark(#f8f9fa,#202326)}
  body[data-kind="video"]{--video-bg:light-dark(#f4f6fb,#141415);--video-panel:light-dark(#fff,#1d1d1f);--video-ink:light-dark(#253047,#f1f1f3);--video-muted:light-dark(#5d6b82,#aaaab2);--video-line:light-dark(#dce2ee,#363638);--video-accent:light-dark(#4662d2,#94baff);height:100dvh;margin:0;overflow:hidden;background:radial-gradient(ellipse at 50% 0,light-dark(#5879e212,#00000000),transparent 65%),var(--video-bg);color:var(--video-ink);font:1rem/1.5 system-ui,sans-serif}
  .video-player{box-sizing:border-box;display:flex;flex-direction:column;gap:22px;width:100%;height:100%;max-width:1440px;margin:auto;padding:28px 36px 20px;outline-offset:-4px}
  .video-header{display:flex;align-items:center;gap:14px;flex:none;min-width:0}
  .video-mark{display:grid;place-items:center;flex:none;width:42px;height:42px;border:1px solid var(--video-line);border-radius:13px;background:var(--video-panel);color:var(--video-accent)}
  .video-mark svg{width:22px;height:22px}
  .video-heading{flex:1;min-width:0}
  .video-eyebrow{display:block;margin:0 0 5px;color:var(--video-muted);font-size:9px;font-weight:650;letter-spacing:.16em}
  .video-name{overflow:hidden;margin:0;font-size:20px;font-weight:600;line-height:1.3;letter-spacing:-.035em;text-overflow:ellipsis;white-space:nowrap}
  .video-private{display:flex;align-items:center;gap:6px;flex:none;padding:7px 10px;border:1px solid var(--video-line);border-radius:999px;color:var(--video-muted);font-size:11px;font-weight:500}
  .video-private svg{width:13px;height:13px}
  .video-player button{display:grid;place-items:center;flex:none;box-sizing:border-box;appearance:none;width:36px;height:36px;padding:0;border:0;border-radius:9px;background:transparent;color:var(--video-muted);font:inherit;cursor:pointer;transition:background 160ms ease,color 160ms ease,transform 160ms ease}
  .video-player button:hover:not(:disabled){background:light-dark(#e7e8ee,#2b2e38);color:var(--video-ink)}
  .video-player button:active:not(:disabled){transform:scale(.94)}
  .video-player button:disabled{opacity:.3;cursor:default}
  .video-player button:focus-visible,.video-player:focus-visible{outline:2px solid var(--video-accent);outline-offset:3px}
  .video-player button svg{width:19px;height:19px;flex:none}
  .video-player .video-close{width:28px;height:28px;margin-left:2px}
  .video-viewer{display:flex;flex-direction:column;flex:1;min-height:0;border:1px solid light-dark(#d1d4de,#333641);border-radius:18px;box-shadow:0 20px 48px light-dark(#2026300d,#0004);background:var(--video-panel);overflow:hidden}
  .video-screen{position:relative;display:grid;place-items:center;flex:1;min-height:0;overflow:hidden;background:#08090c;isolation:isolate}
  .video-screen video{position:absolute;inset:0;width:100%;height:100%;max-width:none;max-height:none;margin:0;object-fit:contain;cursor:pointer}
  .video-screen.is-fill video{object-fit:cover}
  .video-screen::after{position:absolute;inset:0;z-index:1;background:linear-gradient(180deg,#0005,transparent 24%,transparent 70%,#0004);pointer-events:none;content:"";opacity:1;transition:opacity 220ms ease}
  .video-player.is-playing .video-screen::after{opacity:0}
  .video-screen-meta{position:absolute;z-index:2;left:18px;top:16px;display:flex;align-items:center;gap:8px;pointer-events:none;transition:opacity 180ms ease}
  .video-screen-meta span{padding:5px 7px;border:1px solid #ffffff24;border-radius:5px;background:#1011169e;color:#e4e5eb;font:10px ui-monospace,monospace;letter-spacing:.025em;backdrop-filter:blur(10px)}
  .video-player.is-playing .video-screen-meta{opacity:0}
  .video-player.is-playing .video-screen:hover .video-screen-meta{opacity:1}
  .video-player .video-overlay-play{position:absolute;z-index:2;width:72px;height:72px;border:1px solid #ffffff50;border-radius:50%;background:#ffffff18;color:#fff;box-shadow:0 8px 32px #0004;backdrop-filter:blur(16px);transition:background 180ms ease,transform 180ms ease}
  .video-player .video-overlay-play:hover{background:#ffffff30;color:#fff;transform:scale(1.06)}
  .video-overlay-play svg{width:25px!important;height:25px!important;margin-left:3px}
  .video-overlay-caption{position:absolute;top:calc(100% + 13px);width:180px;color:#fff;font-size:11px;font-weight:500;letter-spacing:.015em;text-shadow:0 2px 8px #000;pointer-events:none}
  .video-player.has-playback-error .video-overlay-caption{display:block}
  .video-waiting{position:absolute;z-index:3;display:flex;align-items:center;gap:9px;padding:10px 14px;border:1px solid #ffffff26;border-radius:30px;background:#11131bca;color:#e4e5eb;font-size:11px;backdrop-filter:blur(12px)}
  .video-spinner{width:13px;height:13px;border:2px solid #ffffff30;border-top-color:#d5ccff;border-radius:50%;animation:video-spin 900ms linear infinite}
  .video-dock{flex:none;padding:7px 18px 13px;border-top:1px solid var(--video-line);background:var(--video-panel)}
  .video-timeline{height:24px;margin:0 -5px 6px}
  .video-player .range-rail{height:3px;background:var(--video-line)}
  .video-player .range-buffer{background:light-dark(#c7c9d9,#515462)}
  .video-player .range-fill{background:var(--video-accent)}
  .video-player .range input::-webkit-slider-thumb{width:11px;height:11px;margin-top:-3.5px;background:var(--video-accent);box-shadow:0 0 0 3px light-dark(#6554cf18,#b2a3ff18)}
  .video-player .range input::-moz-range-thumb{width:11px;height:11px;background:var(--video-accent)}
  .video-player .range input:focus-visible{outline-color:var(--video-accent)}
  .video-controls,.video-transport,.video-volume-group,.video-view-tools{display:flex;align-items:center}
  .video-controls{gap:14px;min-width:0;flex-wrap:wrap}
  .video-transport{gap:5px;flex:none}
  .video-player .video-play{width:38px;height:38px;margin-right:4px;border-radius:11px;background:var(--video-accent);color:light-dark(#fff,#142541)}
  .video-player .video-play:hover{background:light-dark(#3854c6,#bdd0ff);color:light-dark(#fff,#142541)}
  .video-player .video-play svg{width:17px;height:17px}
  .video-player .player-skip svg{width:22px;height:22px}
  .video-clock{display:flex;align-items:center;gap:6px;flex:none;color:var(--video-muted);font:11px ui-monospace,monospace;font-variant-numeric:tabular-nums}
  .video-clock #player-current{color:var(--video-ink)}
  .video-clock-divider{opacity:.45}
  .video-volume-group{gap:3px;margin-left:auto}
  .video-volume{width:72px;flex:none}
  .video-volume .range-rail{height:3px}
  .video-view-tools{gap:5px;padding-left:12px;border-left:1px solid var(--video-line)}
  .video-player .video-rate{width:44px;height:30px;border:1px solid var(--video-line);border-radius:7px;font:600 11px ui-monospace,monospace;color:var(--video-ink)}
  .video-player button[aria-pressed="true"].video-focus,.video-player button[aria-pressed="true"].video-fit{background:light-dark(#4662d212,#94baff18);color:var(--video-accent)}
  .video-footer{display:flex;align-items:center;justify-content:space-between;gap:12px;flex:none;min-height:18px;color:var(--video-muted);font-size:10px}
  .video-state{display:flex;align-items:center;gap:7px;margin:0}
  .video-state::before{width:5px;height:5px;border-radius:50%;background:var(--video-muted);content:""}
  .video-player.is-playing .video-state::before{background:light-dark(#39816a,#81c7a1)}
  .video-shortcuts{display:flex;align-items:center;gap:15px}
  .video-shortcuts span{display:flex;align-items:center;gap:5px}
  .video-shortcuts kbd{padding:2px 4px;border:1px solid var(--video-line);border-radius:4px;font-family:inherit;font-size:9px}
  .video-sr{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  .video-player.is-focus{max-width:none;gap:0;padding:0;background:#08090c}
  .video-player.is-focus .video-header{display:none}
  .video-player.is-focus .video-footer{position:absolute;width:1px;height:1px;min-height:0;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  .video-player.is-focus .video-viewer{border:0;border-radius:0;box-shadow:none}
  @keyframes video-spin{to{transform:rotate(360deg)}}
  @media (max-width:700px){.video-player{gap:18px;padding:22px 22px 16px}.video-controls{gap:8px}.video-volume{width:54px}.video-view-tools{gap:2px;padding-left:8px}.video-shortcuts{gap:10px}.video-clock{font-size:10px;gap:4px}}
  @media (max-width:520px){.video-player{gap:14px;padding:16px 14px 12px}.video-name{font-size:15px}.video-mark{width:36px;height:36px;border-radius:10px}.video-header{gap:10px}.video-private{padding:6px}.video-private span{display:none}.video-dock{padding:6px 10px 10px}.video-controls{gap:6px}.video-transport{gap:0}.video-player button{width:30px;height:32px}.video-volume{display:none}.video-view-tools{padding-left:6px}.video-shortcuts span:nth-child(2){display:none}.video-screen-meta{left:12px;top:12px}.video-viewer{border-radius:13px}}
  @media (max-height:480px){.video-player{gap:12px;padding:12px 18px 10px}.video-mark{width:34px;height:34px;border-radius:10px}.video-eyebrow{font-size:8px;margin-bottom:3px}.video-name{font-size:14px}.video-dock{padding-top:3px;padding-bottom:7px}.video-timeline{margin-bottom:2px}.video-footer{position:absolute;width:1px;height:1px;min-height:0;overflow:hidden;clip-path:inset(50%);white-space:nowrap}.video-player .video-overlay-play{width:54px;height:54px}.video-overlay-caption{display:none}}
  @media (prefers-reduced-motion:reduce){.video-player button,.video-player .video-overlay-play,.video-screen::after,.video-screen-meta{transition:none}.video-spinner{animation:none}.video-player button:active:not(:disabled),.video-player .video-overlay-play:hover{transform:none}}
  @media (max-width:380px){body[data-kind="audio"]{padding:12px}.player{padding:16px}.player-art{padding-left:14px;padding-right:14px}}
  @media (max-height:480px){body[data-kind="audio"]{padding:12px}.player{padding:16px}.player-heading{margin-bottom:8px}.player-name{font-size:16px}.player-art{height:96px;margin:12px 0 10px;padding:12px 18px 24px}.player-state{bottom:8px}.player-controls{margin:6px 0 8px}.player .player-play{width:104px;height:40px}.player-tools{padding-top:8px}}
  @media (prefers-reduced-motion:reduce){.player-wave,.player .player-play{transition:none}.player .player-play:active{transform:none}}
  .video-player button:active:not(:disabled){transition-duration:0s}
  .player button,.video-player button{touch-action:manipulation;-webkit-tap-highlight-color:transparent}
  @media (prefers-reduced-transparency:reduce){.video-screen-meta span,.video-waiting{background:#17191d;backdrop-filter:none}.video-player .video-overlay-play{background:#22252a;backdrop-filter:none}}
  @media (prefers-contrast:more){body[data-kind="video"]{--video-ink:light-dark(#12161c,#fff);--video-muted:light-dark(#363e49,#dce0e8);--video-line:light-dark(#68717e,#a6aebb)}.player{border-color:light-dark(#68717e,#a6aebb)}.player-heading,.player-state,.player-times{color:light-dark(#363e49,#dce0e8)}.player button,.video-player button{outline-offset:3px}.video-screen-meta span,.video-waiting{background:#17191d;backdrop-filter:none}.video-player .video-overlay-play{background:#22252a;border-color:#fff;backdrop-filter:none}}
  @media (pointer:coarse){.player .player-skip,.player .player-mute,.player .player-rate,.video-player button{min-width:44px;min-height:44px}.range,.range input{height:44px}}
  body[data-translucent="true"]{background:transparent}
  body[data-kind="pdf"]{--video-bg:light-dark(#f4f6fb,#141415);--video-panel:light-dark(#fff,#1d1d1f);--video-ink:light-dark(#253047,#f1f1f3);--video-muted:light-dark(#686e78,#a0a5af);--video-line:light-dark(#dce2ee,#363638);--video-accent:light-dark(#4662d2,#94baff);height:100dvh;margin:0;overflow:hidden;background:var(--video-bg);color:var(--video-ink);font:1rem/1.5 system-ui,sans-serif}
  .pdf-viewer{display:flex;flex-direction:column;width:100%;height:100dvh;min-width:0;min-height:0;overflow:hidden}
  .pdf-stage{position:relative;flex:1;min-height:0;overflow:auto;overscroll-behavior:contain;outline-offset:-3px}
  .pdf-surface{display:flex;box-sizing:border-box;min-width:100%;min-height:100%;width:max-content;height:max-content;padding:24px}
  .pdf-paper{flex:none;margin:auto;line-height:0;box-shadow:0 3px 18px #0003;background:#fff}
  .pdf-paper canvas{display:block;max-width:none;max-height:none}
  .pdf-password-form{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;padding:24px;background:var(--video-bg);text-align:center}
  .pdf-password-form h2{margin:0;font-size:19px;letter-spacing:-.03em;font-weight:600}
  .pdf-password-form p{margin:0;max-width:280px;color:var(--video-muted);font-size:12px}
  .pdf-password-form label{color:var(--video-muted);font-size:11px}
  .pdf-password-form input{box-sizing:border-box;width:min(280px,100%);height:38px;padding:8px 12px;border:1px solid var(--video-line);border-radius:7px;background:var(--video-panel);color:var(--video-ink);font:13px system-ui,sans-serif}
  .pdf-password-form input:focus-visible,.pdf-unlock:focus-visible{outline:2px solid var(--video-accent);outline-offset:3px}
  .pdf-unlock{appearance:none;height:36px;padding:0 18px;border:0;border-radius:9px;background:light-dark(#4662d2,#226bd4);color:#fff;font:600 12px system-ui,sans-serif;cursor:pointer}
  .pdf-unlock:hover:not(:disabled){background:light-dark(#3854c6,#1c5fc4)}
  .pdf-unlock:disabled{opacity:.4;cursor:default}
  @media(prefers-contrast:more){body[data-kind="pdf"]{--video-ink:light-dark(#12161c,#fff);--video-muted:light-dark(#363e49,#dce0e8);--video-line:light-dark(#68717e,#a6aebb)}}
  @media (prefers-reduced-transparency:reduce),(prefers-contrast:more){body[data-translucent="true"]{background:light-dark(#f4f6fb,#141415)}}
`;

function escapeSandboxText(text) {
  return text.replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
}

function sandboxImageBody(url) {
  return `<main id="preview-stage" tabindex="0" aria-label="Image preview. Pinch to zoom; scroll to pan."><div class="image-surface"><img src="${url}" id="preview-media" alt="File preview" draggable="false"></div></main>`;
}

function sandboxMediaName(name, fallback = "Audio") {
  // Remove control characters from a display label; this is intentionally a control-character regex.
  // eslint-disable-next-line no-control-regex
  const base = String(name ?? "").split(/[\\/]/).pop()?.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  return escapeSandboxText(base || fallback);
}

function sandboxAudioBody(url, name) {
  const label = sandboxMediaName(name);
  const stroke = 'viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';
  const bars = Array.from({ length: 56 }, (_, index) => `<rect x="${index * 6 + 1}" y="56" width="4" height="0" rx="2"/>`).join("");
  return `<main class="player" id="player" tabindex="0" aria-label="Audio player">
    <audio id="preview-media" src="${url}" preload="metadata" disableremoteplayback aria-hidden="true" tabindex="-1"></audio>
    <div class="player-heading"><span class="player-eyebrow">AUDIO PREVIEW</span><span class="player-private"><svg ${stroke}><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11"/><path d="m9 12 2 2 4-4"/></svg>Read only</span></div>
    <h1 class="player-name" title="${label}">${label}</h1>
    <div class="player-art"><svg class="player-wave" id="player-wave" viewBox="0 0 336 112" preserveAspectRatio="none" aria-hidden="true">${bars}</svg><p class="player-state" id="player-state" role="status" aria-live="polite">Ready to play</p></div>
    <p class="player-help">Space plays and pauses. Arrow keys seek by 5 seconds or change volume. M mutes.</p>
    <div class="player-times"><span id="player-current">0:00</span><span id="player-duration">0:00</span></div>
    <div class="range"><div class="range-rail"><div class="range-buffer" id="player-buffer"></div><div class="range-fill" id="player-fill"></div></div><input id="player-seek" type="range" min="0" max="1000" value="0" step="1" aria-label="Playback position" disabled></div>
    <div class="player-controls">
      <button type="button" class="player-skip" id="player-back" aria-label="Back 10 seconds" title="Back 10 seconds" disabled><svg ${stroke}><path d="M3 10a9 9 0 1 1 1 8M3 4v6h6"/><text x="12" y="16" text-anchor="middle">10</text></svg></button>
      <button type="button" class="player-play" id="player-play" aria-label="Play" aria-pressed="false" aria-keyshortcuts="Space" title="Play (Space)"><svg class="icon-play" id="player-play-icon" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M5 5a2 2 0 0 1 3.008-1.728l11.997 6.998a2 2 0 0 1 .003 3.458l-12 7A2 2 0 0 1 5 19z"/></svg><svg class="icon-pause" id="player-pause-icon" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" hidden><rect x="6" y="4" width="4.2" height="16" rx="1.2"/><rect x="13.8" y="4" width="4.2" height="16" rx="1.2"/></svg><span id="player-play-label">Play</span></button>
      <button type="button" class="player-skip" id="player-forward" aria-label="Forward 10 seconds" title="Forward 10 seconds" disabled><svg ${stroke}><path d="M21 10a9 9 0 1 0-1 8M21 4v6h-6"/><text x="12" y="16" text-anchor="middle">10</text></svg></button>
    </div>
    <div class="player-tools">
      <button type="button" class="player-mute" id="player-mute" aria-label="Mute" aria-pressed="false" aria-keyshortcuts="M" title="Mute (M)"><svg id="player-volume-on" ${stroke}><path d="M11 4.702a.705.705 0 0 0-1.203-.498L6.413 7.587A1.4 1.4 0 0 1 5.416 8H3a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2.416a1.4 1.4 0 0 1 .997.413l3.383 3.384A.705.705 0 0 0 11 19.298z"/><path d="M16 9a5 5 0 0 1 0 6"/><path d="M19.364 18.364a9 9 0 0 0 0-12.728"/></svg><svg id="player-volume-off" ${stroke} hidden><path d="M11 4.702a.7.7 0 0 0-1.203-.498L6.413 7.587A1.4 1.4 0 0 1 5.416 8H3a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2.416a1.4 1.4 0 0 1 .997.413l3.383 3.384A.7.7 0 0 0 11 19.298z"/><path d="m16.5 14.5 5-5"/><path d="m16.5 9.5 5 5"/></svg></button>
      <div class="range player-volume"><div class="range-rail"><div class="range-fill" id="player-level"></div></div><input id="player-volume" type="range" min="0" max="100" value="100" step="1" aria-label="Volume"></div>
      <button type="button" class="player-rate" id="player-rate" aria-label="Playback speed 1×" title="Playback speed">1×</button>
    </div>
  </main>`;
}

function sandboxVideoBody(url, name, mime) {
  const label = sandboxMediaName(name, "Video");
  const format = { "video/mp4": "MP4", "video/webm": "WEBM", "video/ogg": "OGG" }[mime];
  const stroke = 'viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';
  return `<main class="video-player" id="player" tabindex="0" aria-label="Video player" aria-describedby="video-help">
    <header class="video-header">
      <div class="video-mark"><svg ${stroke}><rect x="3" y="5" width="14" height="14" rx="3"/><path d="m17 10 4-3v10l-4-3"/></svg></div>
      <div class="video-heading"><span class="video-eyebrow">PRIVATE VIDEO PREVIEW</span><h1 class="video-name" title="${label}">${label}</h1></div>
      <span class="video-private"><svg ${stroke}><rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg><span>Read only</span></span>
      <button type="button" class="video-close" id="video-close" aria-label="Close preview" title="Close preview (Escape)"><svg ${stroke}><path d="m6 6 12 12M6 18 18 6"/></svg></button>
    </header>
    <section class="video-viewer" aria-label="Video and playback controls">
      <div class="video-screen" id="video-screen">
        <video id="preview-media" src="${url}" preload="metadata" playsinline controlslist="nodownload noremoteplayback" disablepictureinpicture disableremoteplayback aria-label="${label}" tabindex="-1"></video>
        <div class="video-screen-meta" aria-hidden="true"><span>${format}</span><span id="video-resolution" hidden></span></div>
        <button type="button" class="video-overlay-play" id="video-overlay-play" aria-label="Play video" title="Play video (Space)"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M6 4.8a1.8 1.8 0 0 1 2.7-1.56l12 6.93a2.1 2.1 0 0 1 0 3.66l-12 6.93A1.8 1.8 0 0 1 6 19.2z"/></svg><span class="video-overlay-caption" id="video-overlay-label">Play video</span></button>
        <div class="video-waiting" id="video-waiting" hidden aria-hidden="true"><span class="video-spinner"></span>Buffering</div>
      </div>
      <div class="video-dock">
        <div class="range video-timeline"><div class="range-rail"><div class="range-buffer" id="player-buffer"></div><div class="range-fill" id="player-fill"></div></div><input id="player-seek" type="range" min="0" max="1000" value="0" step="1" aria-label="Playback position" disabled></div>
        <div class="video-controls">
          <div class="video-transport" role="group" aria-label="Playback">
            <button type="button" class="video-play" id="player-play" aria-label="Play" aria-pressed="false" aria-keyshortcuts="Space K" title="Play (Space)"><svg id="player-play-icon" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M5 5a2 2 0 0 1 3.008-1.728l11.997 6.998a2 2 0 0 1 .003 3.458l-12 7A2 2 0 0 1 5 19z"/></svg><svg id="player-pause-icon" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" hidden><rect x="6" y="4" width="4.2" height="16" rx="1.2"/><rect x="13.8" y="4" width="4.2" height="16" rx="1.2"/></svg><span class="video-sr" id="player-play-label">Play</span></button>
            <button type="button" class="player-skip" id="player-back" aria-label="Back 10 seconds" title="Back 10 seconds (J)" disabled><svg ${stroke}><path d="M3 10a9 9 0 1 1 1 8M3 4v6h6"/><text x="12" y="16" text-anchor="middle">10</text></svg></button>
            <button type="button" class="player-skip" id="player-forward" aria-label="Forward 10 seconds" title="Forward 10 seconds (L)" disabled><svg ${stroke}><path d="M21 10a9 9 0 1 0-1 8M21 4v6h-6"/><text x="12" y="16" text-anchor="middle">10</text></svg></button>
          </div>
          <div class="video-clock"><span id="player-current">0:00</span><span class="video-clock-divider">/</span><span id="player-duration">0:00</span></div>
          <div class="video-volume-group" role="group" aria-label="Volume">
            <button type="button" id="player-mute" aria-label="Mute" aria-pressed="false" aria-keyshortcuts="M" title="Mute (M)"><svg id="player-volume-on" ${stroke}><path d="m11 5-5 4H3v6h3l5 4zM15 8a6 6 0 0 1 0 8M18 5a10 10 0 0 1 0 14"/></svg><svg id="player-volume-off" ${stroke} hidden><path d="m11 5-5 4H3v6h3l5 4zM16 9l5 6M21 9l-5 6"/></svg></button>
            <div class="range video-volume"><div class="range-rail"><div class="range-fill" id="player-level"></div></div><input id="player-volume" type="range" min="0" max="100" value="100" step="1" aria-label="Volume"></div>
          </div>
          <div class="video-view-tools" role="group" aria-label="Viewing options">
            <button type="button" class="video-rate" id="player-rate" aria-label="Playback speed 1×" title="Playback speed. Click to change.">1×</button>
            <button type="button" class="video-fit" id="video-fit" aria-label="Fill viewing area" aria-pressed="false" title="Fill viewing area (crops edges)"><svg ${stroke}><path d="M8 3H3v5M16 3h5v5M3 16v5h5M21 16v5h-5M8 8h8v8H8z"/></svg></button>
            <button type="button" class="video-focus" id="video-focus" aria-label="Enter focus mode" aria-pressed="false" aria-keyshortcuts="F" title="Focus mode (F)"><svg ${stroke}><path d="M8 3H3v5M16 3h5v5M3 16v5h5M21 16v5h-5"/></svg></button>
          </div>
        </div>
      </div>
    </section>
    <footer class="video-footer"><p class="video-state" id="player-state" role="status" aria-live="polite">Ready to play</p><div class="video-shortcuts" aria-hidden="true"><span><kbd>Space</kbd> Play / pause</span><span><kbd>← →</kbd> Seek</span><span><kbd>F</kbd> Focus</span></div></footer>
    <p class="video-sr" id="video-help">Space or K plays and pauses. Left and right arrows seek by 5 seconds; J and L seek by 10 seconds. Up and down arrows change volume. M mutes. F toggles focus mode. Escape leaves focus mode or closes the preview.</p>
  </main>`;
}

let sandboxPdfAssetsPromise;
function loadSandboxPdfAssets() {
  if (sandboxPdfAssetsPromise) return sandboxPdfAssetsPromise;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  sandboxPdfAssetsPromise = fetch("sandbox-pdf-assets.generated.json", { signal: controller.signal, cache: "no-store" })
    .then((response) => { if (!response.ok) throw new Error("PDF viewer could not be loaded. Try again."); return response.json(); })
    .then((assets) => {
      if (assets.hash !== SANDBOX_PDF_SCRIPT_HASH || typeof assets.script !== "string") throw new Error("PDF viewer assets are out of date. Restart FileEncrypt.");
      return assets;
    }).catch((error) => {
      sandboxPdfAssetsPromise = null;
      if (error.name === "AbortError") throw new Error("The PDF viewer could not be loaded in time. Close and reopen the preview.");
      throw error;
    }).finally(() => clearTimeout(timer));
  return sandboxPdfAssetsPromise;
}

function sandboxPdfBody(encoded, name) {
  const label = sandboxMediaName(name, "PDF document");
  return `<main class="pdf-viewer" aria-label="PDF viewer: ${label}" aria-describedby="pdf-help">
    <div id="pdf-stage" class="pdf-stage" tabindex="0" aria-label="PDF page" aria-busy="true"><div class="pdf-surface"><div id="pdf-paper" class="pdf-paper"></div></div>
      <form id="pdf-password-form" class="pdf-password-form" hidden><h2>This PDF is protected</h2><p id="pdf-password-error" role="status"></p><label for="pdf-password">Document password</label><input id="pdf-password" type="password" autocomplete="off" aria-describedby="pdf-password-error" required><button id="pdf-unlock" class="pdf-unlock" type="submit">Unlock PDF</button></form>
    </div>
    <p class="video-sr" id="pdf-state" role="status" aria-live="polite">Opening PDF...</p>
    <p class="video-sr" id="pdf-help">Use the preview header to change pages, zoom, fit the page or width, and rotate. Left and right arrows or Page Up and Page Down change pages. Control plus left and right arrows switch files. Home and End go to the first and last page. Plus and minus zoom. Zero fits the page. R rotates. Escape closes the preview.</p><p id="pdf-text" class="video-sr"></p>
    <div id="pdf-data" hidden>${encoded}</div>
  </main>`;
}

function sandboxDocument(content, name = "", translucent = false, pdfAssets = null) {
  const encoded = content.data;
  content.data = "";
  let body;
  if (content.kind === "text") {
    const bytes = Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
    try {
      body = `<pre>${escapeSandboxText(new TextDecoder("utf-8", { fatal: true }).decode(bytes))}</pre>`;
    } finally {
      bytes.fill(0);
    }
  } else {
    const allowed = {
      image: ["image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/x-icon"],
      audio: ["audio/mpeg", "audio/wav", "audio/ogg", "audio/mp4", "audio/flac"],
      video: ["video/mp4", "video/webm", "video/ogg"],
      pdf: ["application/pdf"],
    };
    if (!allowed[content.kind]?.includes(content.mime)) throw new Error("Unsupported preview format.");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) throw new Error("Invalid preview data.");
    // Data URLs work in an opaque-origin frame without granting same-origin
    // access or exposing a reusable object URL outside that frame.
    const url = `data:${content.mime};base64,${encoded}`;
    body = content.kind === "image" ? sandboxImageBody(url)
      : content.kind === "audio" ? sandboxAudioBody(url, name)
      : content.kind === "pdf" ? sandboxPdfBody(encoded, name)
      : sandboxVideoBody(url, name, content.mime);
  }
  const theme = document.documentElement?.dataset?.theme;
  const themeAttribute = theme === "light" || theme === "dark" ? ` data-theme="${theme}"` : "";
  const translucentAttribute = translucent === true ? ' data-translucent="true"' : "";
  const pdf = content.kind === "pdf";
  if (pdf && (!pdfAssets || pdfAssets.hash !== SANDBOX_PDF_SCRIPT_HASH)) throw new Error("PDF viewer is not ready.");
  const script = pdf ? pdfAssets.script : SANDBOX_VIEWER_SCRIPT;
  const scriptHash = pdf ? SANDBOX_PDF_SCRIPT_HASH : SANDBOX_VIEWER_SCRIPT_HASH;
  const pdfPolicy = pdf ? " worker-src 'none'; font-src blob:;" : "";
  return `<!doctype html><html${themeAttribute}><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:${pdf ? " blob:" : ""}; media-src data:; script-src '${scriptHash}'${pdf ? " 'wasm-unsafe-eval'" : ""}; style-src '${SANDBOX_STYLE_HASH}';${pdfPolicy} base-uri 'none'; form-action 'none'"><style>${SANDBOX_STYLE}</style></head><body data-kind="${content.kind}"${translucentAttribute}>${body}<script${pdf ? ' type="module"' : ""}>${script}</script></body></html>`;
}

function createSandboxFrame(content, name, translucent = false, pdfAssets = null) {
  const frame = document.createElement("iframe");
  frame.setAttribute("sandbox", "allow-scripts");
  frame.setAttribute("referrerpolicy", "no-referrer");
  frame.setAttribute("allow", "camera 'none'; microphone 'none'; geolocation 'none'; clipboard-write 'none'");
  frame.title = `Read-only preview: ${name}`;
  frame.srcdoc = sandboxDocument(content, name, translucent, pdfAssets);
  return frame;
}
