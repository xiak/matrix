// The installed console serves styles from local files only. Adapt the pinned
// FlowGram ESM modules during bundling, without editing node_modules or the
// document's CSP. Fail the build if an SDK upgrade changes this boundary.
module.exports = function flowgramStyles(source) {
  const file = this.resourcePath.replaceAll("\\", "/");
  const sdk = file.split("/@flowgram.ai/").at(-1).split("/")[0];
  function replace(pattern, replacement) {
    const next = source.replace(pattern, replacement);
    if (next === source) throw new Error("Review the FlowGram style adapter for " + sdk);
    source = next;
  }

  if (sdk === "utils") {
    // Keep the SDK's dimension conversion, but update individual CSS properties
    // rather than assigning a serialized style attribute on every pan or zoom.
    replace("const styleStrs = [];", "const remaining = new Set(Array.from(node.style));");
    replace(/styleStrs\.push\([^\n]+\);[\s\S]*?node\.setAttribute\("style", newStyle\);\s*}/,
      `const property = toStyleKey(key);
      remaining.delete(property);
      node.style.setProperty(property, String(value));
    });
    for (const property of remaining) node.style.removeProperty(property);`);
  } else if (sdk === "core") {
    // The playground sets its own cursor. Child nodes inherit it while panning.
    replace(/if \(cursor === "grab" \|\| cursor === "grabbing"\) \{\s*let classSelector[\s\S]*?\n    }\n  }/,
      `this.playgroundNode.toggleAttribute("data-flow-grab", cursor === "grab" || cursor === "grabbing");
  }`);
  } else if (sdk === "editor") {
    // Neither canvas uses the editor's optional form-field flash effect.
    replace("createNodeHighlightPlugin({}),", "");
  } else if (sdk === "free-lines-plugin") {
    // The line SVG and port events stay in FlowGram. The two static wrappers
    // are styled by the owning canvas CSS modules instead of runtime style tags.
    for (const [name, factory] of [["WorkflowPointStyle", "styled"], ["LineStyle", "styled2"]]) {
      replace('import ' + factory + ' from "styled-components";', "");
      replace(new RegExp("var " + name + " = " + factory + "\\.div`[^`$]*`;"), 'var ' + name + ' = "div";');
    }
  }
  return source;
};
