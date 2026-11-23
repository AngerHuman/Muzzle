import { HttpError } from "../errors";
import { errorJson } from "./response";

export type HttpMethod = "GET" | "POST" | "PATCH" | "DELETE" | "HEAD";

export interface RouteContext {
  url: URL;
  params: Record<string, string>;
  /** Client address, computed by the composition root. */
  ip: string;
}

export type RouteHandler = (req: Request, ctx: RouteContext) => Response | Promise<Response>;

export type RouteHandlers = Partial<Record<HttpMethod, RouteHandler>>;

interface RouteDefinition {
  pattern: string;
  segments: string[];
  paramCount: number;
  handlers: RouteHandlers;
}

function splitPath(pathname: string): string[] {
  return pathname.split("/").filter(Boolean);
}

function matchSegments(pattern: string[], actual: string[]): Record<string, string> | undefined {
  if (pattern.length !== actual.length) return undefined;

  const params: Record<string, string> = {};
  for (let index = 0; index < pattern.length; index += 1) {
    const expected = pattern[index] ?? "";
    const value = actual[index] ?? "";

    if (expected.startsWith(":")) {
      params[expected.slice(1)] = value;
      continue;
    }
    if (expected !== value) return undefined;
  }

  return params;
}

function allowedMethods(handlers: RouteHandlers): string {
  return Object.keys(handlers).join(", ");
}

/**
 * A tiny method-aware route table. Static paths win over parameterised paths,
 * and a path that matches while the method does not returns 405 with `allow`.
 */
export class Router {
  private readonly routes: RouteDefinition[] = [];

  add(pattern: string, handlers: RouteHandlers): this {
    const segments = splitPath(pattern);
    const paramCount = segments.filter((segment) => segment.startsWith(":")).length;

    this.routes.push({ pattern, segments, paramCount, handlers });
    // More static segments first; Array#sort is stable, so equal routes keep
    // their registration order.
    this.routes.sort((left, right) => left.paramCount - right.paramCount);
    return this;
  }

  async handle(req: Request, ctx: { url: URL; ip: string }): Promise<Response> {
    const actual = splitPath(ctx.url.pathname);

    for (const route of this.routes) {
      const params = matchSegments(route.segments, actual);
      if (!params) continue;

      const handler = route.handlers[req.method as HttpMethod];
      if (!handler) {
        return errorJson("Method not allowed.", 405, { allow: allowedMethods(route.handlers) });
      }

      return handler(req, { ...ctx, params });
    }

    return errorJson("Not found.", 404);
  }
}

/** Decodes a captured path parameter, mirroring the old segment handling. */
export function decodeParam(value: string | undefined): string {
  if (!value) throw new HttpError(404, "Not found.");
  try {
    return decodeURIComponent(value);
  } catch {
    throw new HttpError(400, "Malformed URL.");
  }
}
