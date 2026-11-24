import { afterEach, describe, expect, test } from "bun:test";
import { getConfig } from "./config";

const saved = { baseUrl: process.env.BASE_URL, token: process.env.TOKEN };

afterEach(() => {
  if (saved.baseUrl === undefined) delete process.env.BASE_URL;
  else process.env.BASE_URL = saved.baseUrl;
  if (saved.token === undefined) delete process.env.TOKEN;
  else process.env.TOKEN = saved.token;
});

describe("getConfig", () => {
  test("returns the explicit baseUrl and token", () => {
    expect(getConfig({ baseUrl: "http://explicit", token: "explicit-token" })).toEqual({
      baseUrl: "http://explicit",
      token: "explicit-token",
    });
  });

  test("falls back to BASE_URL and TOKEN from the environment", () => {
    process.env.BASE_URL = "http://env.example";
    process.env.TOKEN = "env-token";

    expect(getConfig()).toEqual({
      baseUrl: "http://env.example",
      token: "env-token",
    });
  });

  test("rejects a missing BASE_URL", () => {
    delete process.env.BASE_URL;
    process.env.TOKEN = "env-token";

    expect(() => getConfig()).toThrow("BASE_URL is required");
  });

  test("rejects a missing TOKEN", () => {
    process.env.BASE_URL = "http://env.example";
    delete process.env.TOKEN;

    expect(() => getConfig()).toThrow("TOKEN is required");
  });
});
