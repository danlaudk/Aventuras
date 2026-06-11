# Security Best Practices Review

## Executive Summary

I found two critical DOM XSS issues in the content-rendering path and one high-priority hardening gap: the desktop app ships with CSP disabled. Because this is a Tauri webview app with filesystem, process, HTTP, dialog, and updater capabilities enabled, any successful XSS has a much larger blast radius than in a normal browser app.

## Critical Findings

### 1. Untrusted markdown and description content is rendered as HTML without sanitization

Severity: Critical

Location:
- [src/lib/utils/markdown.ts](src/lib/utils/markdown.ts#L18)
- [src/lib/utils/markdown.ts](src/lib/utils/markdown.ts#L57)
- [src/lib/components/story/StoryEntry.svelte](src/lib/components/story/StoryEntry.svelte#L1380)
- [src/lib/components/story/ReasoningBlock.svelte](src/lib/components/story/ReasoningBlock.svelte#L81)
- [src/lib/components/vault/prompts/ImportPreviewDialog.svelte](src/lib/components/vault/prompts/ImportPreviewDialog.svelte#L94)
- [src/lib/components/vault/prompts/PromptPackEditor.svelte](src/lib/components/vault/prompts/PromptPackEditor.svelte#L586)
- [src/lib/components/wizard/steps/StepPackSelection.svelte](src/lib/components/wizard/steps/StepPackSelection.svelte#L78)

Evidence:

```ts
export function parseMarkdown(text: string): string {
  const result = marked.parse(text)
  return typeof result === 'string' ? result : ''
}

export function renderDescription(text: string): string {
  if (text.trimStart().startsWith('<')) return text
  return parseMarkdown(text)
}
```

```svelte
{@html parseMarkdown(entry.originalInput ?? entry.content)}
{@html parseMarkdown(entry.content)}
```

```svelte
{@html renderedContent}
```

Impact:
Malicious story text, imported pack descriptions, reasoning text, or model output can inject executable HTML into the app origin. In a Tauri app, that can expose native capabilities and local data, not just browser-only state.

Fix:
Sanitize before any `{@html}` sink, or stop rendering arbitrary HTML entirely and render text/structured nodes instead. If rich HTML is required, use a well-reviewed sanitizer and keep the raw-HTML fallback in `renderDescription()` out of the trusted path.

Mitigation:
Add a strict CSP after the HTML sinks are repaired, and consider Trusted Types where feasible.

False positive notes:
This is not hypothetical: the app explicitly renders story content and pack descriptions through `{@html}`, and `renderDescription()` intentionally returns raw HTML when the string starts with `<`.

### 2. Inline image rendering builds HTML with unescaped interpolated values

Severity: Critical

Location:
- [src/lib/components/story/StoryEntry.svelte](src/lib/components/story/StoryEntry.svelte#L366)
- [src/lib/components/story/StoryEntry.svelte](src/lib/components/story/StoryEntry.svelte#L771)
- [src/lib/components/story/StoryEntry.svelte](src/lib/components/story/StoryEntry.svelte#L808)
- [src/lib/components/story/StoryEntry.svelte](src/lib/components/story/StoryEntry.svelte#L813)

Evidence:

```ts
if (!newSourceText) {
  newSourceText = targetElement.innerText.trim()
}
await database.updateEmbeddedImage(imageId, { sourceText: newSourceText })
```

```ts
innerHtml += `
  <div class="inline-image-content-wrapper clickable-image" data-image-id="${expandedImage.id}">
    <img src="data:image/png;base64,${expandedImage.imageData}" alt="${expandedImage.sourceText}" class="inline-image-content" />
  </div>`
```

```ts
${expandedImage.errorMessage ? `<span class="placeholder-text">${expandedImage.errorMessage}</span>` : ''}
container.innerHTML = innerHtml
```

Impact:
`sourceText` is derived from story content, and `errorMessage` can come from generation failures. Both are injected into a string assigned to `innerHTML` without escaping, so a crafted story entry or imported content can become DOM XSS as soon as the inline image viewer opens.

Fix:
Build the overlay with DOM APIs (`createElement`, `setAttribute`, `textContent`) or escape every dynamic value before insertion. Do not concatenate untrusted values into HTML strings.

Mitigation:
Keep all user- or model-derived text out of attribute interpolation and innerHTML-based templates.

False positive notes:
The sink is direct and local; this is not a theoretical sanitizer mismatch. The component explicitly reads text from the rendered story and writes it back into the HTML template.

## High Priority Hardening

### 3. CSP is disabled in the Tauri app configuration

Severity: High

Location:
- [src-tauri/tauri.conf.json](src-tauri/tauri.conf.json#L26)
- [src/app.html](src/app.html#L8)
- [src/app.html](src/app.html#L15)

Evidence:

```json
"security": {
  "csp": null
}
```

```html
<link rel="preconnect" href="https://fonts.googleapis.com" />
<script>
```

Impact:
This does not create a vulnerability by itself, but it removes a major defense-in-depth layer for the already-dangerous HTML sinks above. If any XSS slips through, the webview has no CSP backstop to reduce exploitability.

Fix:
Define a real CSP for the app and keep it in sync with the app shell. Avoid `unsafe-inline` and `unsafe-eval` unless there is a reviewed, documented reason. If you must use a meta-delivered CSP, place it before any governed content and remember that some directives are not supported there.

Mitigation:
If a header-based CSP is not practical, use a carefully constrained meta policy and move inline bootstrap code out of the shell where possible.

False positive notes:
The report is intentionally conservative here: CSP is a hardening issue, but in this codebase it meaningfully changes the impact of the critical HTML injection bugs.

## Notes

I did not flag the local sync server, updater, or file-dialog flows as findings because the reviewed code did not show a concrete exploit chain on its own. The three items above are the highest-confidence issues from the surfaces I checked.