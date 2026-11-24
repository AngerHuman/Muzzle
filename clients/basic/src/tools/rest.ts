import { Tool } from ".";

// M3: server-side rest proxy. See server/README.md §8 "secrets.rest" (spec frozen).
// The tool is deliberately NOT registered in src/index.ts until the server
// advertises the `secrets.rest` capability.

interface RestInput {
  key: string;
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}

const SECRET_PLACEHOLDER = "{{SECRET}}";

/**
 * Executes an HTTP request locally, substituting {{SECRET}} with the fetched secret value.
 */
export class RestRequestTool extends Tool {
  name = "rest_request";
  description =
    "Perform an HTTP request, replacing {{SECRET}} placeholders in url, headers, or body with the secret value";
  inputSchema = {
    type: "object",
    properties: {
      key: {
        type: "string",
        description: "Key of the secret to substitute for {{SECRET}}",
      },
      url: {
        type: "string",
        description: "Target URL (may contain {{SECRET}})",
      },
      method: {
        type: "string",
        description: "HTTP method (default: GET)",
      },
      headers: {
        type: "object",
        additionalProperties: { type: "string" },
        description: "HTTP headers (values may contain {{SECRET}})",
      },
      body: {
        type: "string",
        description: "Optional request body (may contain {{SECRET}})",
      },
    },
    required: ["key", "url"],
  };

  async execute(input: unknown) {
    const { key, url, method = "GET", headers = {}, body } = input as Partial<RestInput>;
    if (!key) throw new Error("key is required");
    if (!url) throw new Error("url is required");

    const secret = await this.api.get(key);

    const resolvedUrl = url.replaceAll(SECRET_PLACEHOLDER, secret);
    const resolvedHeaders: Record<string, string> = {};
    for (const [headerName, headerValue] of Object.entries(headers)) {
      resolvedHeaders[headerName] = headerValue.replaceAll(SECRET_PLACEHOLDER, secret);
    }
    const resolvedBody = body?.replaceAll(SECRET_PLACEHOLDER, secret);

    try {
      const response = await fetch(resolvedUrl, {
        method,
        headers: resolvedHeaders,
        body: resolvedBody,
      });

      const responseText = await response.text();
      return {
        status: response.status,
        statusText: response.statusText,
        body: this.redactSecret(responseText, secret),
      };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      throw new Error(this.redactSecret(msg, secret));
    }
  }
}
