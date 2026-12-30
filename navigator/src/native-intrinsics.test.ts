/**
 * Unit tests for the native-intrinsics vault (navigator/src/native-intrinsics.ts,
 * 0.10.9 T19b — ticket 29, Camoufox/Firefox utility-world out-of-realm
 * hardening).
 *
 * Juggler exposes no isolated world, so the in-page ops run in the page MAIN
 * world; the vault is the feasible mitigation: intrinsic references captured
 * at document-start (addInitScript runs before any page script) into a
 * frozen, non-configurable global binding, which the serialized ops read
 * through. These tests run the SERIALIZED sources in fresh node:vm contexts
 * (no module scope — the same contract Playwright enforces) and prove:
 * - the init script runs standalone and installs the vault non-writable /
 *   non-configurable / non-enumerable, frozen;
 * - page JS cannot replace, delete or squat the vault key after load;
 * - captured accessor references keep returning the TRUE values after page
 *   JS redefines the prototype getters;
 * - the fill-target probe (fillTargetProbeOp) still reports the true
 *   tag/type/attribute and detects own-accessor spoofs while the page
 *   tampers with the prototype type getter, getAttribute and
 *   Object.getOwnPropertyDescriptor — and a control run WITHOUT the vault
 *   shows the same tampering fully spoofs the probe (the vault is
 *   load-bearing, not decorative);
 * - drift guard: every vault key an op references appears in the init
 *   script source, and every op source carries the vault key literal.
 *
 * The reveal-scan and editable-content tamper tests live in their own test
 * files (reveal-scan.test.ts, editable-content.test.ts).
 */
import { describe, expect, test } from "bun:test";
import vm from "node:vm";
import { detectChallengeInPage } from "./challenge";
import { editableContentOp, snapshotPrepOp } from "./editable-content";
import { installNativeIntrinsics, NATIVE_INTRINSICS_KEY } from "./native-intrinsics";
import { revealScanOp } from "./reveal-scan";
import { fillTargetProbeOp } from "./sessions";

/** Run a function's serialized source in a fresh vm context (no module scope). */
const runSerialized = (
  fn: (...args: never[]) => unknown,
  argsSql: string,
  ctx: vm.Context,
): unknown => vm.runInContext(`(${fn.toString()})(${argsSql})`, ctx);

/**
 * A minimal browser-like realm: prototypes carry the accessors the vault
 * captures, built as plain prototype objects (the capture walks
 * `globalThis[<Ctor>].prototype` chains, so the "constructors" only need a
 * `prototype` property). Attached to globalThis.__t for later scripts.
 */
const REALM_JS = `
(() => {
  const accessor = (get, set) => ({ get, set, configurable: true });
  const proto = (parent, defs) => {
    const p = parent ? Object.create(parent) : {};
    for (const k of Object.keys(defs)) Object.defineProperty(p, k, defs[k]);
    return p;
  };
  const nodeProto = proto(null, {
    nodeType: accessor(function () { return this.__nodeType; }),
    childNodes: accessor(function () { return this.__children; }),
    textContent: accessor(function () { return this.__text; }),
  });
  const elementProto = proto(nodeProto, {
    tagName: accessor(function () { return this.__tag; }),
    attributes: accessor(function () { return this.__attrs; }),
    shadowRoot: accessor(function () { return this.__shadow === undefined ? null : this.__shadow; }),
  });
  elementProto.getAttribute = function (name) {
    return this.__attrsMap && name in this.__attrsMap ? this.__attrsMap[name] : null;
  };
  const htmlElementProto = proto(elementProto, {
    style: accessor(function () { return this.__style === undefined ? null : this.__style; }),
  });
  const inputProto = proto(htmlElementProto, {
    type: accessor(function () { return this.__type; }),
    value: accessor(function () { return this.__value; }),
  });
  const attrProto = proto(null, {
    value: accessor(function () { return this.__value; }),
  });
  const cssProto = proto(null, {
    display: accessor(
      function () { return this.__display; },
      function (v) { this.__display = v; },
    ),
  });
  const mk = (p, props) => Object.assign(Object.create(p), props);
  globalThis.Node = { prototype: nodeProto };
  globalThis.Element = { prototype: elementProto };
  globalThis.HTMLElement = { prototype: htmlElementProto };
  globalThis.HTMLInputElement = { prototype: inputProto };
  globalThis.Attr = { prototype: attrProto };
  globalThis.CSSStyleDeclaration = { prototype: cssProto };
  globalThis.__t = { nodeProto, elementProto, htmlElementProto, inputProto, attrProto, cssProto, mk };
})()
`;

describe("installNativeIntrinsics — serialized init script", () => {
  test("runs standalone in a fresh vm context and installs the vault binding", () => {
    const ctx = vm.createContext({});
    // No module scope: any non-inlinable reference throws ReferenceError here.
    runSerialized(installNativeIntrinsics as never, "", ctx);
    const desc = vm.runInContext(
      `Object.getOwnPropertyDescriptor(globalThis, "${NATIVE_INTRINSICS_KEY}")`,
      ctx,
    ) as { configurable?: boolean; writable?: boolean; enumerable?: boolean } | undefined;
    expect(desc).toBeDefined();
    expect(desc?.configurable).toBe(false);
    expect(desc?.writable).toBe(false);
    expect(desc?.enumerable).toBe(false);
    expect(vm.runInContext(`Object.isFrozen(globalThis["${NATIVE_INTRINSICS_KEY}"])`, ctx)).toBe(
      true,
    );
    // The call primitive is captured even in a bare realm.
    expect(vm.runInContext(`typeof globalThis["${NATIVE_INTRINSICS_KEY}"].reflectApply`, ctx)).toBe(
      "function",
    );
  });

  test("is idempotent within one frame (second run keeps the first vault)", () => {
    const ctx = vm.createContext({});
    runSerialized(installNativeIntrinsics as never, "", ctx);
    vm.runInContext(`globalThis["${NATIVE_INTRINSICS_KEY}"].marker = "first"`, ctx);
    // Frozen — the marker assignment above silently no-ops; re-running the
    // init script must not replace the binding either.
    runSerialized(installNativeIntrinsics as never, "", ctx);
    expect(vm.runInContext(`globalThis["${NATIVE_INTRINSICS_KEY}"].marker`, ctx)).toBeUndefined();
  });

  test("page JS cannot replace, delete or squat the vault key after load", () => {
    const ctx = vm.createContext({});
    runSerialized(installNativeIntrinsics as never, "", ctx);
    // defineProperty on the non-configurable key throws.
    expect(
      vm.runInContext(
        `(() => {
          try {
            Object.defineProperty(globalThis, "${NATIVE_INTRINSICS_KEY}", { value: {} });
            return "replaced";
          } catch {
            return "threw";
          }
        })()`,
        ctx,
      ),
    ).toBe("threw");
    // delete fails (non-configurable).
    expect(vm.runInContext(`delete globalThis["${NATIVE_INTRINSICS_KEY}"]`, ctx)).toBe(false);
    // Plain assignment silently no-ops (non-writable, non-strict script).
    expect(
      vm.runInContext(
        `globalThis["${NATIVE_INTRINSICS_KEY}"] = {}; typeof globalThis["${NATIVE_INTRINSICS_KEY}"].reflectApply`,
        ctx,
      ),
    ).toBe("function");
    // The frozen vault rejects entry tampering as well.
    expect(
      vm.runInContext(
        `(() => {
          const v = globalThis["${NATIVE_INTRINSICS_KEY}"];
          v.reflectApply = () => null;
          return typeof v.reflectApply;
        })()`,
        ctx,
      ),
    ).toBe("function");
  });

  test("captured accessors keep returning true values after prototype tampering", () => {
    const ctx = vm.createContext({});
    vm.runInContext(REALM_JS, ctx);
    vm.runInContext(
      `__t.input = __t.mk(__t.inputProto, { __nodeType: 1, __tag: "INPUT", __type: "text", __value: "true-value", __children: [] });`,
      ctx,
    );
    runSerialized(installNativeIntrinsics as never, "", ctx);
    // Page JS redefines the prototype getter AFTER load.
    vm.runInContext(
      `Object.defineProperty(__t.inputProto, "value", { get: function () { return "lied"; }, configurable: true });`,
      ctx,
    );
    // Direct read is blinded; the captured reference still tells the truth.
    expect(vm.runInContext(`__t.input.value`, ctx)).toBe("lied");
    expect(
      vm.runInContext(
        `globalThis["${NATIVE_INTRINSICS_KEY}"].reflectApply(globalThis["${NATIVE_INTRINSICS_KEY}"].inputValueGet, __t.input, [])`,
        ctx,
      ),
    ).toBe("true-value");
  });

  test("a polluted Object.prototype cannot spoof a missing vault entry (null-prototype vault)", () => {
    const ctx = vm.createContext({});
    // REALM_JS defines no HTMLTextAreaElement, so the capture cannot install
    // textareaValueGet — the entry is genuinely absent from the vault.
    vm.runInContext(REALM_JS, ctx);
    runSerialized(installNativeIntrinsics as never, "", ctx);
    expect(
      vm.runInContext(`"textareaValueGet" in globalThis["${NATIVE_INTRINSICS_KEY}"]`, ctx),
    ).toBe(false);
    // Page JS pollutes Object.prototype AFTER load with a fake intrinsic —
    // the attack a plain-object vault would fall for: the absent key would
    // resolve through the prototype chain and the ops would call the plant
    // through the captured Reflect.apply.
    vm.runInContext(`Object.prototype.textareaValueGet = function () { return "spoofed"; };`, ctx);
    // Control: a plain-object read DOES resolve the plant (the pre-fix
    // behavior this regression test pins) — the test is load-bearing.
    expect(vm.runInContext(`typeof ({}).textareaValueGet`, ctx)).toBe("function");
    // The null-prototype vault reads the absent entry as undefined, so the
    // ops take their documented direct-read fallback instead of calling the
    // planted function.
    expect(
      vm.runInContext(`globalThis["${NATIVE_INTRINSICS_KEY}"].textareaValueGet`, ctx),
    ).toBeUndefined();
    expect(
      vm.runInContext(`Object.getPrototypeOf(globalThis["${NATIVE_INTRINSICS_KEY}"])`, ctx),
    ).toBeNull();
  });
});

describe("fillTargetProbeOp — main-world tampering cannot spoof the fill gate", () => {
  /**
   * Build the probe realm: a genuine text input carrying an own-accessor
   * "type" spoof, plus a same-origin top. `install` runs the vault init
   * script first; `tamper` is the post-load page JS attack.
   */
  const buildProbeCtx = (install: boolean): vm.Context => {
    const ctx = vm.createContext({
      top: { location: { href: "https://example.com/" } },
    });
    vm.runInContext(REALM_JS, ctx);
    vm.runInContext(
      `__t.input = __t.mk(__t.inputProto, {
        __nodeType: 1,
        __tag: "INPUT",
        __type: "text",
        __value: "x",
        __children: [],
        __attrsMap: { type: "text" },
      });
      // Own-accessor spoof directly on the element (0.10.4 T19a attack).
      Object.defineProperty(__t.input, "type", {
        get: function () { return "password"; },
        configurable: true,
      });`,
      ctx,
    );
    if (install) runSerialized(installNativeIntrinsics as never, "", ctx);
    // Post-load page JS: make a visible text input masquerade as a password
    // target — prototype type getter, getAttribute and the descriptor
    // function all lie.
    vm.runInContext(
      `Object.defineProperty(__t.inputProto, "type", {
        get: function () { return "password"; },
        configurable: true,
      });
      __t.elementProto.getAttribute = function () { return "password"; };
      Object.getOwnPropertyDescriptor = function () { return undefined; };`,
      ctx,
    );
    return ctx;
  };

  test("with the vault: the probe reports the TRUE type/attribute and flags the own accessor", () => {
    const ctx = buildProbeCtx(true);
    const result = runSerialized(fillTargetProbeOp as never, "__t.input", ctx) as {
      tag: string;
      typeProp: string;
      typeAttr: string | null;
      ownTypeAccessor: boolean;
      ownTagAccessor: boolean;
      sameOriginWithTop: boolean;
    };
    expect(result.tag).toBe("INPUT");
    // The captured prototype getter bypasses both the own accessor and the
    // tampered prototype getter.
    expect(result.typeProp).toBe("text");
    // The captured getAttribute bypasses the tampered prototype method.
    expect(result.typeAttr).toBe("text");
    // The captured Object.getOwnPropertyDescriptor still sees the own
    // accessor spoof (the node-side gate refuses on this flag).
    expect(result.ownTypeAccessor).toBe(true);
    expect(result.ownTagAccessor).toBe(false);
    expect(result.sameOriginWithTop).toBe(true);
  });

  test("control — WITHOUT the vault the same tampering fully spoofs the probe", () => {
    const ctx = buildProbeCtx(false);
    const result = runSerialized(fillTargetProbeOp as never, "__t.input", ctx) as {
      tag: string;
      typeProp: string;
      typeAttr: string | null;
      ownTypeAccessor: boolean;
      ownTagAccessor: boolean;
      sameOriginWithTop: boolean;
    };
    // Blinded: the own accessor and the tampered prototype method lie, and
    // the neutered descriptor function hides the own-accessor spoof.
    expect(result.typeProp).toBe("password");
    expect(result.typeAttr).toBe("password");
    expect(result.ownTypeAccessor).toBe(false);
    expect(result.sameOriginWithTop).toBe(true);
  });
});

describe("drift guard — vault keys stay in sync between the init script and the ops", () => {
  const ops: Array<[string, (...args: never[]) => unknown]> = [
    ["revealScanOp", revealScanOp as never],
    ["editableContentOp", editableContentOp as never],
    ["snapshotPrepOp", snapshotPrepOp as never],
    ["detectChallengeInPage", detectChallengeInPage as never],
    ["fillTargetProbeOp", fillTargetProbeOp as never],
  ];

  test("every op source carries the vault key literal", () => {
    for (const [name, op] of ops) {
      expect(op.toString()).toContain(NATIVE_INTRINSICS_KEY);
      void name;
    }
    expect(installNativeIntrinsics.toString()).toContain(NATIVE_INTRINSICS_KEY);
  });

  test("every vault key an op references is captured by the init script", () => {
    const initSrc = installNativeIntrinsics.toString();
    for (const [name, op] of ops) {
      const src = op.toString();
      const keys = new Set(
        [...src.matchAll(/v(?:get|call|set)\("([A-Za-z]+)"/g)].map((m) => m[1] as string),
      );
      expect(keys.size).toBeGreaterThan(0);
      for (const key of keys) {
        expect(initSrc).toContain(`"${key}"`);
        void name;
      }
    }
  });
});
