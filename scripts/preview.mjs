// Bundle optional in-memory sample data in a separate, standalone, network-free preview.
import { build } from "vite";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import path from "node:path";
const dest = process.env.OUT || "out";
await mkdir(dest, { recursive: true });
const { output } = await build({
  mode: "preview",
  build: {
    write: false,
    assetsInlineLimit: 1000000,
    rollupOptions: { output: { inlineDynamicImports: true } },
  },
});
const embed = async (file, mime) =>
  "data:" + mime + ";base64," + (await readFile(file)).toString("base64");
const logo = await embed("public/veloce.svg", "image/svg+xml");
let js = output
  .find((x) => x.type === "chunk")
  .code.replaceAll("./veloce.svg", logo);
let css = output.find((x) => x.fileName.endsWith(".css")).source;
for (const f of ["vazirmatn_regular.ttf", "vazirmatn_bold.ttf"]) {
  const data = await embed("public/" + f, "font/ttf");
  css = css.replace(new RegExp("(?:[./]+)?" + f, "g"), data);
}
const flags = {};
for (const country of ["de", "nl", "gb", "fr", "ca", "fi", "se", "jp"])
  flags[country] = await embed(
    "public/flags/" + country + ".svg",
    "image/svg+xml",
  );
const replaced = js.replace(
  /"\.\/flags\/"\+([\w$]+)\+"\.svg"/g,
  "(" + JSON.stringify(flags) + ")[$1]",
);
if (js === replaced) throw Error("Missing flag references");
const html =
  '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Veloce · UI preview</title><style>' +
  css +
  '</style></head><body style="margin:0;background:#0b0e16"><div id="root"></div><script type="module">' +
  replaced.replace(/<\/script/gi, "<\\/script") +
  "</script></body></html>";
await writeFile(path.join(dest, "Veloce-preview.html"), html);
