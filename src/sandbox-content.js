// scripts/build-csp.mjs hashes this exact stylesheet for the preview CSP.
const SANDBOX_IMAGE_ZOOMS = [25, 50, 75, 100, 125, 150, 200, 300, 400];
const SANDBOX_STYLE = "html{color-scheme:light dark;font-size:87.5%;font-optical-sizing:auto}body{margin:1.15rem;font:1rem/1.55 system-ui,sans-serif}[hidden]{display:none !important}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:1rem/1.6 ui-monospace,monospace}img,video{display:block;max-width:100%;max-height:85vh;margin:auto}" + `
  html[data-theme="light"]{color-scheme:light}html[data-theme="dark"]{color-scheme:dark}
  body[data-kind="image"]{height:100vh;margin:0;overflow:hidden;background:light-dark(#f4f6fb,#141415);-webkit-user-select:none;user-select:none}
  #preview-stage{height:100%;overflow:auto;outline-offset:-3px}
  .image-surface{display:flex;box-sizing:border-box;min-width:100%;min-height:100%;width:max-content;height:max-content;padding:24px}
  .image-surface img{flex:none;max-width:none;max-height:none;margin:auto;visibility:hidden;-webkit-user-drag:none}
  body[data-kind="audio"]{--audio-ink:light-dark(#24262d,#f5f5f7);--audio-muted:light-dark(#6b6d78,#aaaab5);--audio-accent:light-dark(#4662d2,#a2b6ff);--audio-line:light-dark(#e6e7ed,#38383f);min-height:100vh;min-height:100dvh;margin:0;display:grid;place-items:center;box-sizing:border-box;padding:28px;background:light-dark(#f4f5f8,#141415);color:var(--audio-ink);font:1rem/1.5 system-ui,sans-serif}
  .player{position:relative;box-sizing:border-box;width:min(35rem,100%);min-width:0;padding:28px;border:1px solid light-dark(#ffffff,#38383f);border-radius:28px;background:light-dark(#ffffff,#202023);box-shadow:0 2px 6px light-dark(#24262d04,#0001),0 20px 60px -18px light-dark(#24262d26,#0009)}
  .player:focus-visible{outline:2px solid light-dark(#5d7cba,#94b5f5);outline-offset:4px}
  .player audio{position:absolute;width:1px;height:1px;opacity:0;pointer-events:none}
  .player-heading{display:flex;align-items:center;gap:10px;margin-bottom:20px;color:var(--audio-muted)}
  .player-mark{display:grid;place-items:center;flex:none;width:36px;height:36px;border-radius:11px;background:light-dark(#eef1ff,#30364d);color:var(--audio-accent)}
  .player-mark svg{width:20px;height:20px}
  .player-eyebrow{font-size:.82rem;font-weight:600;letter-spacing:.01em}
  .player-private{display:inline-flex;align-items:center;gap:5px;margin-left:auto;padding:5px 8px;border-radius:999px;background:light-dark(#f4f5f7,#2c2c31);font-size:.75rem;font-weight:500;white-space:nowrap}
  .player-private svg{width:13px;height:13px}
  .player-name{margin:0;font-size:clamp(1.25rem,3.8vw,1.65rem);font-weight:650;letter-spacing:-.03em;line-height:1.25;overflow-wrap:anywhere;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}
  .player-format{margin:7px 0 0;color:var(--audio-muted);font-size:.82rem;letter-spacing:.01em}
  .player-art{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;box-sizing:border-box;height:clamp(128px,22vh,164px);margin:22px 0 18px;padding:16px 24px 40px;border:1px solid light-dark(#e9ecf7,#35394a);border-radius:18px;background:linear-gradient(180deg,light-dark(#f4f6ff,#292d3e),light-dark(#f9faff,#242733));overflow:hidden}
  .player-art::before{position:absolute;left:24px;right:24px;top:calc(50% - 12px);height:1px;background:light-dark(#dfe4f5,#3c435b);content:""}
  .player-wave{position:relative;display:block;width:100%;height:100%;max-height:104px;color:var(--audio-accent);opacity:.5;transition:opacity 180ms ease}
  .player.is-playing .player-wave{opacity:1}
  .player-wave rect{fill:currentColor}
  .player-idle{position:absolute;top:calc(50% - 36px);display:grid;place-items:center;width:48px;height:48px;border-radius:50%;background:light-dark(#f4f6ff,#292d3e);color:var(--audio-accent);opacity:1;transition:opacity 180ms ease;pointer-events:none}
  .player-idle svg{width:26px;height:26px}
  .player.is-playing .player-idle{opacity:0}
  .player-state{position:absolute;left:12px;right:12px;bottom:14px;display:flex;align-items:center;justify-content:center;gap:6px;margin:0;color:var(--audio-muted);font-size:.78rem;text-align:center}
  .player-state::before{width:5px;height:5px;border-radius:50%;background:light-dark(#a0a5af,#686e78);content:""}
  .player.is-playing .player-state::before{background:light-dark(#287451,#81c7a1)}
  .player-help,.player #player-play-label{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  .player-times{display:flex;justify-content:space-between;margin:2px 7px 0;color:var(--audio-muted);font-size:.78rem;font-variant-numeric:tabular-nums;letter-spacing:.02em}
  .player-times #player-current{color:var(--audio-ink);font-weight:500}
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
  .player-controls{display:flex;align-items:center;justify-content:center;gap:28px;margin:18px 0 24px}
  .player button{appearance:none;padding:0;border:0;background:transparent;color:inherit;font:inherit;cursor:pointer;transition:background 160ms ease,color 160ms ease,transform 180ms ease}
  .player button:disabled{opacity:.35;cursor:default}
  .player button:focus-visible{outline:2px solid light-dark(#5d7cba,#94b5f5);outline-offset:3px}
  .player .player-skip{display:grid;place-items:center;width:44px;height:44px;border-radius:50%;color:var(--audio-ink)}
  .player-skip svg{width:26px;height:26px}
  .player-skip text{fill:currentColor;stroke:none;font:600 8px "Segoe UI",sans-serif}
  .player .player-skip:hover:not(:disabled){background:light-dark(#f8f9fa,#202326);color:inherit}
  .player .player-play{display:flex;align-items:center;justify-content:center;flex:none;width:60px;height:60px;border-radius:50%;background:light-dark(#4662d2,#a2b6ff);color:light-dark(#fff,#182144);box-shadow:inset 0 1px 0 #ffffff24,0 4px 12px light-dark(#4662d22b,#0003)}
  .player .player-play:hover{background:light-dark(#3854c6,#bac8ff)}
  .player button:active:not(:disabled){transform:scale(.94);background:light-dark(#e0e3e8,#3a3e46);transition-duration:0s}
  .player .player-play:active:not(:disabled){background:light-dark(#3854c6,#bac8ff)}
  .player-play svg{width:24px;height:24px;flex:none}
  .player-play .icon-play{margin-left:3px}
  .player-tools{display:flex;align-items:center;gap:8px;padding-top:14px;border-top:1px solid var(--audio-line)}
  .player .player-mute{display:grid;place-items:center;width:36px;height:36px;flex:none;border-radius:50%;color:var(--audio-muted)}
  .player .player-mute:hover{background:light-dark(#f8f9fa,#202326);color:inherit}
  .player-mute svg{width:18px;height:18px}
  .player-volume{flex:1;max-width:126px}
  .player-volume .range-rail{left:6px;right:6px;height:3px}
  .player-volume .range-fill{background:light-dark(#343b48,#e1e5ec)}
  .player-volume input::-webkit-slider-thumb{width:12px;height:12px;margin-top:-4.5px}
  .player-volume input::-moz-range-thumb{width:12px;height:12px}
  .player .player-rate{display:inline-flex;align-items:center;justify-content:center;min-width:52px;height:32px;margin-left:auto;padding:0 10px;border-radius:999px;background:light-dark(#f2f3f6,#2e2e35);font-size:.82rem;font-weight:600;font-variant-numeric:tabular-nums}
  .player .player-rate:hover{background:light-dark(#f8f9fa,#202326)}
  .player .range-rail{background:var(--audio-line)}
  .player .range-fill{background:var(--audio-accent)}
  .player .player-volume .range-fill{background:var(--audio-muted)}
  .player .range input::-webkit-slider-thumb{background:light-dark(#fff,#f5f5f7);box-shadow:0 0 0 1px light-dark(#0000000d,#0002),0 1px 4px #0003}
  .player .range input::-moz-range-thumb{background:light-dark(#fff,#f5f5f7);box-shadow:0 0 0 1px light-dark(#0000000d,#0002),0 1px 4px #0003}
  .player .range input:focus-visible::-webkit-slider-thumb{box-shadow:0 0 0 3px var(--audio-accent)}
  .player .range input:focus-visible::-moz-range-thumb{box-shadow:0 0 0 3px var(--audio-accent)}
  .player .range:active .range-rail{height:6px}
  body[data-kind="video"]{--video-ink:#f7f7fa;--video-muted:#c2c3ce;--video-line:#ffffff30;--video-accent:#fff;height:100dvh;margin:0;overflow:hidden;background:light-dark(#f4f5f8,#141415);color:var(--video-ink);font:1rem/1.5 system-ui,sans-serif}
  .video-player{box-sizing:border-box;display:flex;width:100%;height:100%;min-height:0;padding:12px;outline-offset:-4px}
  .video-player button{display:grid;place-items:center;flex:none;box-sizing:border-box;appearance:none;width:36px;height:36px;padding:0;border:0;border-radius:50%;background:transparent;color:var(--video-muted);font:inherit;cursor:pointer;transition:background 160ms ease,color 160ms ease,transform 160ms ease}
  .video-player button:hover:not(:disabled){background:#ffffff1f;color:var(--video-ink)}
  .video-player button:active:not(:disabled){transform:scale(.94);background:#ffffff30}
  .video-player button:disabled{opacity:.3;cursor:default}
  .video-player button:focus-visible,.video-player:focus-visible{outline:2px solid #a2b6ff;outline-offset:3px}
  .video-player button svg{width:19px;height:19px;flex:none}
  .video-viewer{position:relative;display:flex;flex:1;min-width:0;min-height:0;border:1px solid light-dark(#d8d9e0,#323238);border-radius:16px;background:#08090c;overflow:hidden;isolation:isolate}
  .video-screen{position:relative;display:grid;place-items:center;flex:1;min-width:0;min-height:0;overflow:hidden;background:#08090c}
  .video-screen video{position:absolute;inset:0;width:100%;height:100%;max-width:none;max-height:none;margin:0;object-fit:contain;cursor:pointer}
  .video-screen.is-fill video{object-fit:cover}
  .video-screen::after{position:absolute;inset:0;z-index:1;background:linear-gradient(180deg,#0003,transparent 20%);pointer-events:none;content:"";opacity:1;transition:opacity 180ms ease}
  .video-screen-meta{position:absolute;z-index:2;left:16px;top:16px;display:flex;align-items:center;gap:7px;pointer-events:none;transition:opacity 180ms ease}
  .video-screen-meta span{padding:4px 7px;border:1px solid #ffffff24;border-radius:6px;background:#17181dbd;color:#e9e9ee;font-size:.72rem;font-weight:500;letter-spacing:.01em;backdrop-filter:blur(12px)}
  .video-player .video-overlay-play{display:flex;align-items:center;justify-content:center;position:absolute;z-index:2;width:64px;height:64px;border:1px solid #ffffff50;border-radius:50%;background:#28293070;color:#fff;box-shadow:0 4px 24px #0003;backdrop-filter:blur(20px);transition:background 180ms ease,transform 180ms ease}
  .video-player .video-overlay-play:hover{background:#4546509e;color:#fff}
  .video-overlay-play svg{width:24px!important;height:24px!important;display:block;margin:0;transform:translateX(1px)}
  .video-overlay-caption{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  .video-player.has-playback-error .video-overlay-caption{top:calc(100% + 14px);width:220px;height:auto;margin:0;overflow:visible;clip-path:none;white-space:normal;color:#fff;font-size:.82rem;font-weight:500;text-align:center;text-shadow:0 2px 8px #000}
  .video-waiting{position:absolute;z-index:3;display:flex;align-items:center;gap:9px;padding:10px 14px;border:1px solid #ffffff26;border-radius:30px;background:#17181dcc;color:#e9e9ee;font-size:.82rem;backdrop-filter:blur(16px)}
  .video-spinner{width:13px;height:13px;border:2px solid #ffffff30;border-top-color:#fff;border-radius:50%;animation:video-spin 900ms linear infinite}
  .video-dock{position:absolute;z-index:4;left:50%;bottom:18px;box-sizing:border-box;width:min(760px,calc(100% - 36px));padding:8px 16px 12px;border:1px solid #ffffff40;border-radius:20px;background:#ffffff14;box-shadow:inset 0 1px 0 #ffffff24,0 8px 28px #0003;-webkit-backdrop-filter:blur(32px) saturate(160%);backdrop-filter:blur(32px) saturate(160%);text-shadow:0 1px 3px #0009;transform:translateX(-50%);opacity:1;transition:opacity 180ms ease}
  .video-dock button svg{filter:drop-shadow(0 1px 1px #0008)}
  .video-timeline{height:24px;margin:0 -5px 5px}
  .video-player .range-rail{height:3px;background:var(--video-line)}
  .video-player .range-buffer{background:#ffffff3d}
  .video-player .range-fill{background:#eeeef5}
  .video-player .range input::-webkit-slider-thumb{width:11px;height:11px;margin-top:-3.5px;background:#fff;box-shadow:0 1px 4px #0004}
  .video-player .range input::-moz-range-thumb{width:11px;height:11px;background:#fff;box-shadow:0 1px 4px #0004}
  .video-player .range input:focus-visible{outline-color:#a2b6ff}
  .video-player .range input:focus-visible::-webkit-slider-thumb{box-shadow:0 0 0 3px #a2b6ff}
  .video-player .range input:focus-visible::-moz-range-thumb{box-shadow:0 0 0 3px #a2b6ff}
  .video-player .range:active .range-rail{height:5px}
  .video-controls,.video-transport,.video-volume-group,.video-view-tools{display:flex;align-items:center}
  .video-controls{gap:14px;min-width:0;flex-wrap:wrap}
  .video-transport{gap:4px;flex:none}
  .video-player .video-play{display:flex;align-items:center;justify-content:center;width:38px;height:38px;margin-right:4px;background:#ffffff18;color:#fff}
  .video-player .video-play:hover{background:#ffffff2e;color:#fff}
  .video-player .video-play svg{display:block;width:18px;height:18px;margin:0}
  .video-play #player-play-icon{transform:translateX(1px)}
  .video-player .player-skip svg{width:22px;height:22px}
  .video-clock{display:flex;align-items:center;gap:6px;flex:none;color:var(--video-muted);font-size:.82rem;font-variant-numeric:tabular-nums;letter-spacing:.015em}
  .video-clock #player-current{color:var(--video-ink);font-weight:500}
  .video-clock-divider{opacity:.45}
  .video-volume-group{gap:3px;margin-left:auto}
  .video-volume{width:72px;flex:none}
  .video-volume .range-rail{height:3px}
  .video-view-tools{gap:5px;padding-left:12px;border-left:1px solid var(--video-line)}
  .video-player .video-rate{width:44px;height:30px;border-radius:999px;background:#ffffff12;font-size:.8rem;font-weight:600;font-variant-numeric:tabular-nums;color:var(--video-ink)}
  .video-player button[aria-pressed="true"].video-focus,.video-player button[aria-pressed="true"].video-pip,.video-player button[aria-expanded="true"].video-settings-toggle{background:#ffffff26;color:#fff}
  .video-settings{display:flex}
  .video-settings-panel{position:absolute;right:12px;bottom:calc(100% + 10px);box-sizing:border-box;width:min(250px,calc(100vw - 64px));padding:6px;border:1px solid #ffffff30;border-radius:12px;background:#202127;color:var(--video-ink);box-shadow:0 8px 28px #0005;text-shadow:none}
  .video-player .video-fit{display:flex;align-items:center;gap:12px;width:100%;height:auto;min-height:58px;padding:10px;border-radius:8px;text-align:left}
  .video-fit-copy{flex:1;font-size:.85rem;font-weight:500}
  .video-fit-copy small{display:block;margin-top:3px;color:var(--video-muted);font-size:.75rem;font-weight:400;line-height:1.4}
  .video-fit-check{opacity:0}
  .video-fit[aria-pressed="true"] .video-fit-check{opacity:1}
  .video-sr{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  .video-player.is-idle .video-dock{opacity:0;pointer-events:none}
  .video-player.is-idle .video-screen-meta,.video-player.is-idle .video-screen::after{opacity:0}
  .video-player.is-idle,.video-player.is-idle video{cursor:none}
  .video-player.is-fullscreen{padding:0;background:#08090c}
  .video-player.is-fullscreen .video-viewer{border:0;border-radius:0}
  @keyframes video-spin{to{transform:rotate(360deg)}}
  @media (max-width:700px){.video-controls{gap:8px}.video-volume{width:54px}.video-view-tools{gap:2px;padding-left:8px}.video-clock{gap:4px}}
  @media (max-width:520px){.video-player{padding:8px}.video-dock{bottom:10px;width:calc(100% - 20px);padding:6px 10px 10px;border-radius:16px}.video-controls{gap:6px}.video-transport{gap:0}.video-player button{width:30px;height:32px}.video-volume{display:none}.video-view-tools{padding-left:6px}.video-clock{font-size:.75rem}.video-screen-meta{left:12px;top:12px}.video-viewer{border-radius:12px}}
  @media (max-width:380px){.video-controls{row-gap:8px}.video-clock{margin-left:auto}.video-volume-group{margin-left:0}.video-view-tools{margin-left:auto}.video-dock{padding-inline:12px}.video-transport{gap:2px}}
  @media (max-height:480px){.video-player{padding:8px}.video-dock{bottom:10px;padding-top:3px;padding-bottom:7px}.video-timeline{margin-bottom:2px}.video-player .video-overlay-play{width:54px;height:54px}}
  @media (prefers-reduced-motion:reduce){.video-player button,.video-player .video-overlay-play,.video-screen::after,.video-screen-meta,.video-dock{transition:none}.video-spinner{animation:none}.video-player button:active:not(:disabled){transform:none}}
  @media (max-width:380px){body[data-kind="audio"]{padding:14px}.player{padding:20px;border-radius:22px}.player-heading{gap:8px;margin-bottom:16px}.player-mark{width:32px;height:32px}.player-art{padding-left:14px;padding-right:14px}.player-controls{gap:24px}}
  @media (max-height:540px){body[data-kind="audio"]{padding:16px}.player{padding:20px}.player-heading{margin-bottom:12px}.player-name{font-size:1.25rem}.player-art{height:100px;margin:14px 0 8px;padding:10px 18px 34px}.player-art::before{top:calc(50% - 12px)}.player-state{bottom:9px}.player-controls{margin:10px 0 14px}.player .player-play{width:50px;height:50px}.player-tools{padding-top:8px}}
  @media (prefers-reduced-motion:reduce){.player-wave,.player-idle,.player button{transition:none}.player button:active:not(:disabled){transform:none}.player.is-playing .player-idle{opacity:1}}
  .video-player button:active:not(:disabled){transition-duration:0s}
  .player button,.video-player button{touch-action:manipulation;-webkit-tap-highlight-color:transparent}
  @media (prefers-reduced-transparency:reduce){.video-screen-meta span,.video-waiting,.video-dock{background:#202127;-webkit-backdrop-filter:none;backdrop-filter:none}.video-player .video-overlay-play{background:#22252a;backdrop-filter:none}}
  @media (prefers-contrast:more){body[data-kind="video"]{--video-ink:#fff;--video-muted:#fff;--video-line:#ffffffa6}.video-dock{background:#17191d;border-color:#fff;-webkit-backdrop-filter:none;backdrop-filter:none}body[data-kind="audio"]{--audio-ink:light-dark(#12161c,#fff);--audio-muted:light-dark(#363e49,#dce0e8);--audio-line:light-dark(#68717e,#a6aebb)}.player,.player-art{border-color:light-dark(#68717e,#a6aebb)}.player button,.video-player button{outline-offset:3px}.video-screen-meta span,.video-waiting{background:#17191d;backdrop-filter:none}.video-player .video-overlay-play{background:#22252a;border-color:#fff;backdrop-filter:none}}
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

function sandboxAudioBody(url, name, mime) {
  const label = sandboxMediaName(name);
  const format = { "audio/mpeg": "MP3", "audio/wav": "WAV", "audio/ogg": "OGG", "audio/mp4": "M4A", "audio/flac": "FLAC" }[mime];
  const stroke = 'viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';
  const bars = Array.from({ length: 56 }, (_, index) => `<rect x="${index * 6 + 1}" y="56" width="4" height="0" rx="2"/>`).join("");
  return `<main class="player" id="player" tabindex="0" aria-label="Audio player" aria-describedby="player-help">
    <audio id="preview-media" src="${url}" preload="metadata" disableremoteplayback aria-hidden="true" tabindex="-1"></audio>
    <div class="player-heading"><span class="player-mark"><svg ${stroke}><path d="M9 18V5l12-2v13M9 9l12-2"/><ellipse cx="6" cy="18" rx="3" ry="3"/><ellipse cx="18" cy="16" rx="3" ry="3"/></svg></span><span class="player-eyebrow">Audio preview</span><span class="player-private"><svg ${stroke}><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11"/><path d="m9 12 2 2 4-4"/></svg>Read only</span></div>
    <h1 class="player-name" title="${label}">${label}</h1>
    <p class="player-format">${format ? format + " audio" : "Audio file"}</p>
    <div class="player-art"><svg class="player-wave" id="player-wave" viewBox="0 0 336 112" preserveAspectRatio="none" aria-hidden="true">${bars}</svg><span class="player-idle" aria-hidden="true"><svg ${stroke}><path d="M4 10v4M8 6v12M12 3v18M16 7v10M20 10v4"/></svg></span><p class="player-state" id="player-state" role="status" aria-live="polite">Ready to play</p></div>
    <p class="player-help" id="player-help">Space plays and pauses. Arrow keys seek by 5 seconds or change volume. M mutes. Escape closes the preview.</p>
    <div class="range"><div class="range-rail"><div class="range-buffer" id="player-buffer"></div><div class="range-fill" id="player-fill"></div></div><input id="player-seek" type="range" min="0" max="1000" value="0" step="1" aria-label="Playback position" disabled></div>
    <div class="player-times"><span id="player-current">0:00</span><span id="player-duration">0:00</span></div>
    <div class="player-controls" role="group" aria-label="Playback">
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
    <h1 class="video-sr">${label}</h1>
    <section class="video-viewer" aria-label="Video and playback controls">
      <div class="video-screen" id="video-screen">
        <video id="preview-media" src="${url}" preload="metadata" playsinline controlslist="nodownload noremoteplayback" disableremoteplayback aria-label="${label}" tabindex="-1"></video>
        <div class="video-screen-meta" aria-hidden="true"><span>${format}</span><span id="video-resolution" hidden></span></div>
        <button type="button" class="video-overlay-play" id="video-overlay-play" aria-label="Play video" title="Play video (Space)"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M6 4.8a1.8 1.8 0 0 1 2.7-1.56l12 6.93a2.1 2.1 0 0 1 0 3.66l-12 6.93A1.8 1.8 0 0 1 6 19.2z"/></svg><span class="video-overlay-caption" id="video-overlay-label">Play video</span></button>
        <div class="video-waiting" id="video-waiting" hidden aria-hidden="true"><span class="video-spinner"></span>Buffering</div>
      </div>
      <div class="video-dock" id="video-dock" role="group" aria-label="Video playback controls">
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
            <div class="video-settings" id="video-settings">
              <button type="button" class="video-settings-toggle" id="video-settings-toggle" aria-label="Video settings" aria-expanded="false" aria-controls="video-settings-panel" title="Video settings"><svg ${stroke}><path d="M3 7h6m4 0h8M3 17h10m4 0h4"/><circle cx="11" cy="7" r="2"/><circle cx="15" cy="17" r="2"/></svg></button>
              <div class="video-settings-panel" id="video-settings-panel" role="group" aria-label="Video settings" hidden>
                <button type="button" class="video-fit" id="video-fit" aria-label="Fill viewing area" aria-describedby="video-fit-description" aria-pressed="false"><span class="video-fit-copy">Fill viewing area<small id="video-fit-description">Crops edges to remove black bars</small></span><svg class="video-fit-check" ${stroke}><path d="m5 12 4 4L19 6"/></svg></button>
              </div>
            </div>
            <button type="button" class="video-pip" id="video-pip" aria-label="Enter picture-in-picture" aria-pressed="false" title="Picture-in-Picture" hidden disabled><svg ${stroke}><rect x="3" y="4" width="18" height="16" rx="2"/><rect x="11" y="11" width="7" height="6" rx="1" fill="currentColor" stroke="none"/></svg></button>
            <button type="button" class="video-focus" id="video-focus" aria-label="Enter fullscreen" aria-pressed="false" aria-keyshortcuts="F" title="Fullscreen (F)"><svg id="video-fullscreen-enter" ${stroke}><path d="M8 3H3v5M16 3h5v5M3 16v5h5M21 16v5h-5"/></svg><svg id="video-fullscreen-exit" ${stroke} hidden><path d="M3 8h5V3M16 3v5h5M8 21v-5H3M21 16h-5v5"/></svg></button>
          </div>
        </div>
      </div>
    </section>
    <p class="video-sr" id="player-state" role="status" aria-live="polite">Ready to play</p>
    <p class="video-sr" id="video-help">Space or K plays and pauses. Left and right arrows seek by 5 seconds; J and L seek by 10 seconds. Up and down arrows change volume. M mutes. F toggles fullscreen. Plus and minus zoom the video, and zero resets zoom. Escape exits fullscreen or closes the preview.</p>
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
      : content.kind === "audio" ? sandboxAudioBody(url, name, content.mime)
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
  frame.setAttribute("allow", "camera 'none'; microphone 'none'; geolocation 'none'; clipboard-write 'none'; picture-in-picture " + (content.kind === "video" ? "*" : "'none'"));
  frame.title = `Read-only preview: ${name}`;
  frame.srcdoc = sandboxDocument(content, name, translucent, pdfAssets);
  return frame;
}
