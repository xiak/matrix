// Inventory source paths as well as call sites. Route pages delegate rendering
// to layouts, and an authorized or pending branch may never mount in preview.
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const root = fileURLToPath(new URL("../src", import.meta.url));
const read = path => readFileSync(join(root, path), "utf8");
const paths = readdirSync(root, { recursive: true })
  .map(path => path.replaceAll("\\", "/")).sort();
const unique = list => [...new Set(list)].sort();
const basic = new Set(["badge", "brand", "button", "choice", "input", "progress",
  "select", "skeleton", "statistic", "typography"]);
const styleSheets = {};
const views = [];

for (const path of paths.filter(path => path.endsWith(".css"))) {
  const css = read(path).replace(/\/\*[\s\S]*?\*\//g, "");
  styleSheets[path] = {
    states: unique(css.match(/:(?:hover|active|focus[\w-]*|disabled|checked|invalid|indeterminate|read-only|open)\b|\[(?:data-|aria-|open|disabled)[^\]]*\]/g) ?? []),
    motion: unique(Array.from(css.matchAll(/(?:^|[{;\s])((?:animation|transition)(?:-[\w-]+)?:[^;}]+)/g),
      match => match[1].replace(/\s+/g, " "))),
    conditions: unique(css.match(/@(?:container|media|supports)\s+[^{\n]+/g) ?? [])
  };
}

for (const path of paths.filter(path => path.endsWith(".tsx") && !path.includes(".test.") && !path.endsWith("Fixture.tsx"))) {
  const source = ts.createSourceFile(path, read(path), ts.ScriptTarget.Latest, true);
  const modules = source.statements.filter(ts.isImportDeclaration).map(node => node.moduleSpecifier.text);
  const styles = modules.filter(name => name.endsWith(".css")).map(name =>
    name.startsWith("@/") ? name.slice(2) : relative(root, resolve(root, dirname(path), name)).replaceAll("\\", "/"));
  const owners = new Map();
  const interactions = new Map();

  function visit(node, owner) {
    if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isVariableDeclaration(node)) {
      const name = node.name?.getText(source);
      if (name && /^[A-Z]\w*$/.test(name)) owner = name;
    }
    if (ts.isStringLiteral(node) && /^(?:Enter|Escape|Tab|Arrow\w+|Home|End|Backspace|Delete|PageUp|PageDown)$/.test(node.text)) {
      if (!interactions.has(owner)) interactions.set(owner, new Set());
      interactions.get(owner).add(node.text);
    }
    if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
      const tag = node.tagName.getText(source);
      const props = node.attributes.properties.filter(ts.isJsxAttribute).map(attr => attr.name.getText(source));
      if (!owners.has(owner)) owners.set(owner, []);
      owners.get(owner).push({
        line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1, tag,
        events: props.filter(key => /^on[A-Z]/.test(key)),
        states: props.filter(key => /^(?:aria-|data-|disabled|active|checked|selected|invalid|busy|loading|open|pending|required|readOnly|status|variant|size|value|role)/.test(key))
      });
    }
    ts.forEachChild(node, child => visit(child, owner));
  }
  visit(source, "default");
  for (const [name, sites] of owners) {
    const layer = path.startsWith("ui/xiak/")
      ? basic.has(path.split("/")[2]) && !/PageSkeleton|PasswordInput|SearchInput|RadioGroup/.test(path + name)
        ? "basic" : "composed"
      : "business";
    views.push({ path, name, layer, styles, keys: [...(interactions.get(name) ?? [])], sites });
  }
}

process.stdout.write(JSON.stringify({
  pages: paths.filter(path => /\/(?:page|layout|error|not-found)\.tsx$/.test(path)),
  views, styleSheets
}, null, 2) + "\n");
