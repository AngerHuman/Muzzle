/**
 * Native-intrinsics vault — 0.10.9 T19b (ticket 29, "Camoufox/Firefox
 * utility-world out-of-realm hardening").
 *
 * PROBLEM. Playwright drives Camoufox/Firefox over the Juggler protocol,
 * which — unlike Chromium's CDP — exposes NO `Page.createIsolatedWorld`:
 * every `frame.evaluate` runs in the page MAIN world, in the same realm as
 * page JavaScript. Page JS can therefore tamper with the very intrinsics an
 * in-page assertion relies on AFTER the document loads: replace
 * `JSON.stringify` / `Object.keys`, override `Array.prototype.map` /
 * `String.prototype.includes`, redefine DOM accessors
 * (`HTMLInputElement.prototype.value`, `Node.prototype.textContent`,
 * `Element.prototype.tagName`, `HTMLElement.prototype.isContentEditable`,
 * `CSSStyleDeclaration.prototype.display`, …) or globals
 * (`getComputedStyle`, `Document.prototype.querySelector`). The 0.10.4 T19a
 * hardening already removed the *secret-bearing* dependencies (no password
 * values cross into the page; matching happens in the navigator process) and
 * made the reveal-scan walk avoid mutable *methods* — but the walks still
 * READ page-reachable DOM getters, so a page that redefines
 * `HTMLInputElement.prototype.value` to return "" could blind the reveal
 * scan, and a page that redefines `isContentEditable`/`textContent` could
 * hide editable content from the snapshot redaction.
 *
 * WHAT THIS MODULE DOES (the strongest mitigation Juggler allows).
 * `installNativeIntrinsics` runs via `context.addInitScript`, which
 * Playwright guarantees executes at DOCUMENT-START — before any page script
 * in every frame (the same mechanism the closed-shadow-root registry uses;
 * see session-service.ts, where both init scripts are installed during
 * session open, before the session's first navigation). At that moment every
 * intrinsic is still native, so the script captures REFERENCES to the
 * native functions and accessor descriptors into a frozen vault object,
 * defined on globalThis as non-writable, non-configurable and
 * non-enumerable under a fixed key. Page JS that tampers with globals or
 * prototypes AFTER load replaces the *properties* it can reach; it cannot
 * change what the captured function objects ARE, and it cannot replace or
 * delete the vault binding itself. The in-page ops (revealScanOp,
 * editableContentOp, snapshotPrepOp, detectChallengeInPage,
 * fillTargetProbeOp) then perform every assertion-critical read through the
 * vault: captured accessors are invoked with the captured `Reflect.apply`
 * — called as a DIRECT call, which page JS cannot intercept by overriding
 * `Function.prototype.call` — so a tampered prototype getter is never
 * consulted.
 *
 * WHAT THIS MODULE DOES NOT DO — honest threat-model boundary (accepted,
 * documented in docs/design/navigator.md):
 * - FULL out-of-realm / utility-world evaluation is NOT achievable over
 *   Juggler. The ops still EXECUTE in the page main world; this vault is
 *   intrinsic-capture hardening, not realm isolation. No isolation is
 *   claimed that is not enforced.
 * - Page JS shares the realm and can still deny service (neuter evaluation
 *   itself, wedge the frame) — every such failure fails CLOSED
 *   (screenshot_blocked_sensitive / snapshot_unredactable / fill refusal).
 * - Page JS owns the DOM itself: the vault guarantees the ops read the TRUE
 *   DOM state through native accessors, but the page can of course mutate
 *   its own DOM (that is content, not spoofing).
 * - Deep arms-race residuals Juggler cannot isolate: prototype INDEX
 *   setters on Array.prototype/Object.prototype intercepting indexed
 *   writes on op-internal arrays; page JS replacing globals the ops use
 *   only in throw paths (`Error`); tampering with Playwright's own injected
 *   script serialization (breaks evaluation loudly, fail-closed); nodes
 *   that are not instances of the captured interface (SVG/MathML elements,
 *   namespaced XML) fall back to direct reads for interface-specific
 *   getters (style, isContentEditable, innerText, input value/type) — the
 *   0.10.4 T19a baseline for those node kinds.
 * - A frame whose document committed BEFORE the init scripts were installed
 *   (a persistent-profile initial page) has no vault; the ops fall back to
 *   the direct-read baseline there until the next navigation. The hard
 *   pre-fill boundary (Hub allowed_domains + assertLiveHost + the fill
 *   target gate) is unaffected either way.
 * - The vault key is readable by page JS (it sits on globalThis). Reading
 *   it yields only native functions the page already had; the binding
 *   cannot be replaced, deleted or frozen-over. Fingerprinting Muzzle's
 *   presence via the key is accepted (same class as the shadow registry
 *   key).
 *
 * FALLBACK SEMANTICS. When the vault or a single entry is absent (init
 * script failure, pre-installation frame, interface missing in the realm),
 * each op read falls back to the direct property access — the shipped
 * 0.10.4 T19a baseline — so absence never weakens below the previous
 * release and never bricks a session. The vault object has a NULL
 * PROTOTYPE (Object.create(null)): an absent entry reads as `undefined`,
 * never as a value page JS planted on Object.prototype after load (a
 * plain-object vault would resolve missing keys through the prototype
 * chain and let a polluted Object.prototype spoof an intrinsic). A captured native that THROWS (only
 * possible when the receiver is not a genuine instance of the captured
 * interface — page JS cannot brand-forge a genuine element) also falls
 * back to the direct read for that node; for genuine instances the
 * captured native never throws, so the tamper-proof path is total where
 * it matters.
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY globalThis — no
 * module-scope runtime values, no imports, no closures. The vault key and
 * every entry name are inline literals here; the ops read the vault through
 * the shared prelude source in serialized-ops.ts (0.10.14 T43), which
 * withSerializedParts splices into every op — native-intrinsics.test.ts
 * drift-guards that every key an op uses appears in this source and vice
 * versa.
 */

/**
 * Global key of the native-intrinsics vault installed by
 * installNativeIntrinsics. Fixed (not random) because the init script and
 * the serialized ops must agree on it; the property is defined
 * non-configurable/non-writable before any page script runs, so page JS
 * cannot delete, replace or squat it.
 *
 * Exported for the unit tests. The serialized in-page functions CANNOT
 * reference this binding (Playwright serializes only the function source),
 * so the init script carries the key as an inline literal and the shared
 * op prelude in serialized-ops.ts carries the same literal — the
 * drift-guard test in native-intrinsics.test.ts checks every generated op
 * source against this constant.
 */
export const NATIVE_INTRINSICS_KEY = "__muzzle_native_intrinsics__";

/**
 * Node-side structural mirror of the vault, for typing the values the ops
 * read back out of it. The in-page code cannot reference this interface at
 * runtime (type-only references are erased and safe).
 */
export interface NativeIntrinsicsVault {
  /** Captured Reflect.apply — the call primitive every vault call uses. */
  reflectApply?: (fn: unknown, thisArg: unknown, args: unknown[]) => unknown;
  defineProperty?: unknown;
  getOwnPropertyDescriptor?: unknown;
  getComputedStyle?: unknown;
  docQuerySelector?: unknown;
  docQuerySelectorAll?: unknown;
  elGetAttribute?: unknown;
  elAppend?: unknown;
  elReplaceChildren?: unknown;
  getRootNode?: unknown;
  strToLowerCase?: unknown;
  strIncludes?: unknown;
  strSlice?: unknown;
  strTrim?: unknown;
  nodeTypeGet?: unknown;
  childNodesGet?: unknown;
  textContentGet?: unknown;
  isConnectedGet?: unknown;
  parentElementGet?: unknown;
  tagNameGet?: unknown;
  attributesGet?: unknown;
  shadowRootGet?: unknown;
  inputTypeGet?: unknown;
  inputValueGet?: unknown;
  textareaValueGet?: unknown;
  attrValueGet?: unknown;
  styleGet?: unknown;
  styleDisplayGet?: unknown;
  styleDisplaySet?: unknown;
  isContentEditableGet?: unknown;
  innerTextGet?: unknown;
  documentElementGet?: unknown;
  bodyGet?: unknown;
  titleGet?: unknown;
  designModeGet?: unknown;
  hostGet?: unknown;
  scriptSrcGet?: unknown;
  linkHrefGet?: unknown;
}

/** Structural mirror of the property descriptors the capture walks. */
interface CapturedDescriptor {
  value?: unknown;
  get?: unknown;
  set?: unknown;
}

/**
 * Context init script (0.10.9 T19b): capture native intrinsic references
 * into a frozen, non-configurable vault BEFORE any page script runs in this
 * frame. Installed via context.addInitScript in openSession (session-service.ts)
 * alongside installClosedShadowRegistry, during session open — before the
 * session's first navigation — so every document the session commits runs
 * this first.
 *
 * Best-effort by design: a realm where defineProperty is already neutered
 * (impossible at genuine document-start, defensive only) simply gets no
 * vault, and the ops fall back to their direct-read baseline rather than
 * bricking the session open.
 *
 * SELF-CONTAINED BY CONTRACT — only globalThis may be referenced; every
 * entry name is an inline literal kept in sync with the ops by the
 * drift-guard test in native-intrinsics.test.ts.
 */
export function installNativeIntrinsics(): void {
  const g = globalThis as unknown as Record<string, unknown>;
  const KEY = "__muzzle_native_intrinsics__";
  if (g[KEY] !== undefined) return; // already installed in this frame

  // Null-prototype vault (review follow-up): an entry the capture could not
  // install (interface missing in this realm) must read as `undefined` so the
  // ops take their documented direct-read fallback. A plain `{}` vault would
  // resolve absent keys through Object.prototype — which page JS can pollute
  // AFTER load — letting a planted `Object.prototype.<key>` spoof an
  // intrinsic the ops would then call through the captured Reflect.apply.
  const vault: Record<string, unknown> = Object.create(null) as Record<string, unknown>;

  // Everything read below is still native: this script runs at
  // document-start, before any page script in the frame.
  const captureFn = (owner: unknown, prop: string, outKey: string): void => {
    const fn = (owner as Record<string, unknown> | null | undefined)?.[prop];
    if (typeof fn === "function") vault[outKey] = fn;
  };

  // Walk the prototype chain from a global constructor's prototype to find
  // an accessor/method descriptor (handles mixins and browser differences).
  const findDescriptor = (ctorName: string, prop: string): CapturedDescriptor | undefined => {
    let proto = (g[ctorName] as { prototype?: unknown } | undefined)?.prototype;
    while (proto !== null && proto !== undefined) {
      const desc = Object.getOwnPropertyDescriptor(proto, prop) as CapturedDescriptor | undefined;
      if (desc !== undefined) return desc;
      proto = Object.getPrototypeOf(proto) as unknown;
    }
    return undefined;
  };

  const captureGetter = (ctorName: string, prop: string, outKey: string): void => {
    const desc = findDescriptor(ctorName, prop);
    if (desc !== undefined && typeof desc.get === "function") vault[outKey] = desc.get;
  };
  const captureSetter = (ctorName: string, prop: string, outKey: string): void => {
    const desc = findDescriptor(ctorName, prop);
    if (desc !== undefined && typeof desc.set === "function") vault[outKey] = desc.set;
  };
  const captureMethod = (ctorName: string, prop: string, outKey: string): void => {
    const desc = findDescriptor(ctorName, prop);
    if (desc !== undefined && typeof desc.value === "function") vault[outKey] = desc.value;
  };

  // Call primitives first: every vault-backed call in the ops goes through
  // the captured Reflect.apply, invoked as a DIRECT call — page JS cannot
  // intercept it by overriding Function.prototype.call or Reflect.apply
  // after load (those replace properties; the captured reference still
  // points at the native function).
  captureFn(Reflect, "apply", "reflectApply");
  captureFn(Object, "defineProperty", "defineProperty");
  captureFn(Object, "getOwnPropertyDescriptor", "getOwnPropertyDescriptor");
  captureFn(g, "getComputedStyle", "getComputedStyle");
  captureFn(String.prototype, "toLowerCase", "strToLowerCase");
  captureFn(String.prototype, "includes", "strIncludes");
  captureFn(String.prototype, "slice", "strSlice");
  captureFn(String.prototype, "trim", "strTrim");

  // DOM methods, captured off the prototype descriptors so a page that
  // replaces the prototype property later cannot swap them.
  captureMethod("Document", "querySelector", "docQuerySelector");
  captureMethod("Document", "querySelectorAll", "docQuerySelectorAll");
  captureMethod("Element", "getAttribute", "elGetAttribute");
  captureMethod("Element", "append", "elAppend");
  captureMethod("Element", "replaceChildren", "elReplaceChildren");
  captureMethod("Node", "getRootNode", "getRootNode");

  // DOM accessors — the assertion-critical reads (control values, rendered
  // text, editability, visibility, attributes, tree structure).
  captureGetter("Node", "nodeType", "nodeTypeGet");
  captureGetter("Node", "childNodes", "childNodesGet");
  captureGetter("Node", "textContent", "textContentGet");
  captureGetter("Node", "isConnected", "isConnectedGet");
  captureGetter("Node", "parentElement", "parentElementGet");
  captureGetter("Element", "tagName", "tagNameGet");
  captureGetter("Element", "attributes", "attributesGet");
  captureGetter("Element", "shadowRoot", "shadowRootGet");
  captureGetter("HTMLInputElement", "type", "inputTypeGet");
  captureGetter("HTMLInputElement", "value", "inputValueGet");
  captureGetter("HTMLTextAreaElement", "value", "textareaValueGet");
  captureGetter("Attr", "value", "attrValueGet");
  captureGetter("HTMLElement", "style", "styleGet");
  captureGetter("CSSStyleDeclaration", "display", "styleDisplayGet");
  captureSetter("CSSStyleDeclaration", "display", "styleDisplaySet");
  captureGetter("HTMLElement", "isContentEditable", "isContentEditableGet");
  captureGetter("HTMLElement", "innerText", "innerTextGet");
  captureGetter("Document", "documentElement", "documentElementGet");
  captureGetter("Document", "body", "bodyGet");
  captureGetter("Document", "title", "titleGet");
  captureGetter("Document", "designMode", "designModeGet");
  captureGetter("ShadowRoot", "host", "hostGet");
  captureGetter("HTMLScriptElement", "src", "scriptSrcGet");
  captureGetter("HTMLLinkElement", "href", "linkHrefGet");

  try {
    // Frozen vault + non-writable/non-configurable/non-enumerable binding:
    // page JS can neither replace the vault, delete the key, nor mutate the
    // captured entries. The values are native function references — reading
    // them gives page JS nothing it did not already have.
    Object.defineProperty(g, KEY, {
      value: Object.freeze(vault),
      writable: false,
      configurable: false,
      enumerable: false,
    });
  } catch {
    // defineProperty neutered — no vault in this frame; the ops fall back
    // to their direct-read baseline (documented in the module header).
  }
}
