// Display icons describe filenames; they do not determine preview support.
// Pass a decrypted name only after it has been authenticated for the current key.
function fileIconKind(name) {
  const extension = String(name).split(/[\\/]/).pop().match(/\.([^.]+)$/)?.[1].toLowerCase() || "";
  if (extension === "fenc") return "encryptedFile";
  if (/^(zip|7z|rar|tar|gz|bz2|xz|tgz)$/.test(extension)) return "archive";
  if (/^(png|jpe?g|gif|webp|bmp|ico|svg|avif|heic|heif|tiff?)$/.test(extension)) return "image";
  if (/^(mp3|wav|ogg|oga|flac|m4a|aac|aiff?|opus)$/.test(extension)) return "audio";
  if (/^(mp4|m4v|webm|mov|mkv|ogv|avi|wmv)$/.test(extension)) return "video";
  if (/^(csv|tsv|xlsx?|xlsm|xlsb|ods)$/.test(extension)) return "spreadsheet";
  if (/^(js|jsx|ts|tsx|mjs|cjs|html?|xml|css|scss|sass|less|json|jsonl|ya?ml|toml|ini|conf|env|plist|rs|py|sql|sh|bash|ps1|bat|cmd|c|h|cpp|hpp|cs|java|go|rb|php|swift|kt|kts|vue|svelte)$/.test(extension)) return "code";
  if (/^(txt|md|markdown|log|pdf|docx?|odt|rtf)$/.test(extension)) return "text";
  return "file";
}
