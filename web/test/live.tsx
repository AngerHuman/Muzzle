import type { ReactElement } from "react";
import { AdminLiveProvider } from "../src/shared/admin-live";
import { render } from "./render";

/**
 * Renders a page under the app-wide admin connection. Tests still see exactly
 * one stub socket: the socket belongs to the provider, not to the page.
 */
export function renderLive(element: ReactElement): { container: HTMLElement } {
  return render(<AdminLiveProvider>{element}</AdminLiveProvider>);
}
