import { readFile, writeFile } from "node:fs/promises";

const MARKER = "__PIXWARDEN_CJS_ENTRY__";
const patch = async (file, expression) => {
  const url = new URL(file, import.meta.url);
  const source = await readFile(url, "utf8");
  if (!source.includes(MARKER)) throw new Error(`${file} does not contain ${MARKER}`);
  await writeFile(url, source.replaceAll(MARKER, expression), "utf8");
};

await writeFile(new URL("../dist/cjs/package.json", import.meta.url), '{"type":"commonjs"}\n', "utf8");
await patch("../dist/index.js", 'fileURLToPath(new URL("./cjs/index.js", import.meta.url))');
await patch("../dist/cjs/index.js", "__filename");
