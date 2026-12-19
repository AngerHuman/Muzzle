import { describe, expect, test } from "bun:test";
import { EMPTY_LOGS_URL, parseLogsUrl, serializeLogsUrl } from "./logs-url";
import { EMPTY_FILTER_STATE } from "./unified-logs";

describe("parseLogsUrl", () => {
  test("a bare query is the honest default state", () => {
    expect(parseLogsUrl("")).toEqual(EMPTY_LOGS_URL);
    expect(parseLogsUrl("?")).toEqual(EMPTY_LOGS_URL);
  });

  test("reads every parameter", () => {
    const state = parseLogsUrl(
      "?family=sudo&errors=1&outcome=pending&exclave=ex_9&method=sudo.request&q=nginx&inspect=sudo%3Asreq_01",
    );
    expect(state.filter).toEqual({
      family: "sudo",
      errorsOnly: true,
      outcome: "pending",
      exclaveId: "ex_9",
      // A method under the Sudo category is normalized away in one place.
      method: "",
      q: "nginx",
    });
    expect(state.inspect).toBe("sudo:sreq_01");
  });

  test("drops values outside their vocabulary instead of trusting them", () => {
    const state = parseLogsUrl("?family=bogus&outcome=bogus&method=bogus.method&errors=0");
    expect(state.filter.family).toBe("all");
    expect(state.filter.outcome).toBe("");
    expect(state.filter.method).toBe("");
    expect(state.filter.errorsOnly).toBe(false);
  });

  test("keeps an unknown exclave (the bar shows a chip for it)", () => {
    expect(parseLogsUrl("?exclave=ex_gone").filter.exclaveId).toBe("ex_gone");
  });

  test("drops a malformed inspect uid", () => {
    expect(parseLogsUrl("?inspect=bogus").inspect).toBeNull();
    expect(parseLogsUrl("?inspect=op%3A").inspect).toBeNull();
    expect(parseLogsUrl("?inspect=op%3A42").inspect).toBe("op:42");
  });

  test("keeps a method under a non-sudo family", () => {
    expect(parseLogsUrl("?family=secrets&method=secrets.get").filter.method).toBe("secrets.get");
  });
});

describe("serializeLogsUrl", () => {
  test("the default state serializes to the bare path", () => {
    expect(serializeLogsUrl(EMPTY_LOGS_URL)).toBe("");
    expect(serializeLogsUrl({ filter: { ...EMPTY_FILTER_STATE }, inspect: null })).toBe("");
  });

  test("omits empty values and includes set ones", () => {
    const search = serializeLogsUrl({
      filter: {
        ...EMPTY_FILTER_STATE,
        family: "secrets",
        outcome: "err",
        exclaveId: "ex_1",
        method: "secrets.get",
        q: "alpha",
        errorsOnly: true,
      },
      inspect: "op:42",
    });
    const params = new URLSearchParams(search);
    expect(params.get("family")).toBe("secrets");
    expect(params.get("errors")).toBe("1");
    expect(params.get("outcome")).toBe("err");
    expect(params.get("exclave")).toBe("ex_1");
    expect(params.get("method")).toBe("secrets.get");
    expect(params.get("q")).toBe("alpha");
    expect(params.get("inspect")).toBe("op:42");
  });

  test("round-trips through parseLogsUrl", () => {
    const state = parseLogsUrl("?family=system&outcome=ok&exclave=ex_2&q=update&inspect=op%3A7");
    expect(parseLogsUrl(`?${serializeLogsUrl(state)}`)).toEqual(state);
  });
});
