import { useCallback, useEffect, useRef, useState } from "react";
import {
  apiErrorStatus,
  logout as apiLogout,
  fetchHealth,
  fetchSession,
  type HealthResponse,
  UNAUTHORIZED_EVENT,
} from "./api";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Sidebar } from "./components/Sidebar";
import {
  type Notify,
  type ToastAction,
  type ToastItem,
  type ToastTone,
  ToastViewport,
} from "./components/Toast";
import { Topbar } from "./components/Topbar";
import { useTheme } from "./hooks/useTheme";
import { LogoMark } from "./icons";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { BrowserPage } from "./pages/BrowserPage";
import { ExclavesPage } from "./pages/ExclavesPage";
import { LoginPage } from "./pages/LoginPage";
import { LogsPage } from "./pages/LogsPage";
import { SecretsPage } from "./pages/SecretsPage";
import { SourcesPage } from "./pages/SourcesPage";
import { AdminLiveProvider, isPendingApproval, useAdminLive } from "./shared/admin-live";
import {
  isShellRoute,
  ROUTE_TITLES,
  type Route,
  readRoute,
  type ShellRoute,
  toAppRoute,
} from "./shared/routes";
import { isAdminOperationProjection, type SessionUser } from "./shared/types";
import "./index.css";

type AuthState =
  | { status: "checking" }
  | { status: "anonymous" }
  | { status: "authenticated"; user: SessionUser };

/** The most toasts the viewport ever stacks; older ones drop off (PR 4 review). */
const MAX_TOASTS = 5;

export function App() {
  const theme = useTheme();
  const [auth, setAuth] = useState<AuthState>({ status: "checking" });
  const [route, setRoute] = useState<Route>(readRoute);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastId = useRef(0);
  /** Auto-dismiss timers by toast id, so a dismissal cancels its own timer. */
  const toastTimers = useRef(new Map<number, number>());

  const dismissToast = useCallback((id: number) => {
    const timer = toastTimers.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      toastTimers.current.delete(id);
    }
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const addToast = useCallback(
    (title: string, message: string | undefined, tone: ToastTone, action?: ToastAction) => {
      toastId.current += 1;
      const id = toastId.current;

      const timer = window.setTimeout(() => {
        toastTimers.current.delete(id);
        setToasts((current) => current.filter((toast) => toast.id !== id));
      }, 4_200);
      toastTimers.current.set(id, timer);

      setToasts((current) => {
        const next = [
          ...current,
          { id, title, message, tone, ...(action !== undefined ? { action } : {}) },
        ];
        // A burst (many approval requests at once) must not stack unbounded:
        // keep the newest few. A dropped toast's timer still fires later and
        // filters an id that is already gone — a harmless no-op.
        return next.length > MAX_TOASTS ? next.slice(next.length - MAX_TOASTS) : next;
      });
    },
    [],
  );

  const notify = useCallback<Notify>(
    (title, message, tone = "info") => {
      addToast(title, message, tone);
    },
    [addToast],
  );

  // Timers outlive a toast that was dismissed by hand, and they would outlive
  // the app too: clear what is left when the shell goes away.
  useEffect(() => {
    const timers = toastTimers.current;
    return () => {
      for (const timer of timers.values()) window.clearTimeout(timer);
      timers.clear();
    };
  }, []);

  // Mobile drawer accessibility: while the drawer is open, focus moves into
  // it, Tab cycles within the drawer + scrim, Escape closes and focus returns
  // to the menu trigger. The closed drawer is visibility:hidden (CSS), so it
  // is out of the tab order and the accessibility tree; the main column is
  // inert while open so the background is unreachable. One window listener
  // covers both dispatch paths: a keydown on document bubbles up to window,
  // and one dispatched directly on window targets it.
  useEffect(() => {
    if (!menuOpen) return;
    const sidebar = document.getElementById("app-sidebar");
    const focusTarget =
      sidebar?.querySelector<HTMLElement>(".sidebar__close") ??
      sidebar?.querySelector<HTMLElement>("a[href], button");
    focusTarget?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setMenuOpen(false);
        return;
      }
      if (event.key !== "Tab") return;
      const scrim = document.querySelector<HTMLElement>(".sidebar-scrim.is-open");
      // DOM order: the scrim button precedes the aside, so it is the first
      // stop and the last drawer control is the wrap point.
      const focusables = [
        ...(scrim ? [scrim] : []),
        ...Array.from(
          sidebar?.querySelectorAll<HTMLElement>("a[href], button:not(:disabled)") ?? [],
        ),
      ];
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      if (event.shiftKey && active === first) {
        event.preventDefault();
        last?.focus();
      } else if (!event.shiftKey && active === last) {
        event.preventDefault();
        first?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      // Restore focus to the trigger when the drawer closes while focus was
      // inside it (Escape, scrim click, or a hidden focused element).
      const active = document.activeElement;
      const insideDrawer =
        active instanceof HTMLElement &&
        (active === document.body ||
          active.closest(".sidebar") !== null ||
          active.closest(".sidebar-scrim") !== null);
      if (insideDrawer) menuButtonRef.current?.focus();
    };
  }, [menuOpen]);

  const navigate = useCallback((next: Route, options?: { replace?: boolean }) => {
    if (window.location.pathname !== next) {
      if (options?.replace) {
        window.history.replaceState(null, "", next);
      } else {
        window.history.pushState(null, "", next);
      }
    }

    setRoute(next);
    setMenuOpen(false);
    window.scrollTo(0, 0);
  }, []);

  /**
   * Stable Review-action target for the approval notifier: an inline arrow
   * here would change identity every render and re-subscribe the notifier's
   * socket listener each time (PR 4 review).
   */
  const openApprovals = useCallback(() => navigate("/approvals"), [navigate]);

  // Session and health bootstrap share one cancelled flag: both probes fly
  // from the first render, and an unmount cancels both late answers. Health
  // is public, so it is probed before sign-in too. It answers two questions
  // the bundle cannot: whether builds are faked (`mock`) and which product
  // version is actually running — the console shows the Hub's version, never
  // a hardcoded one, so a release needs no console rebuild.
  useEffect(() => {
    let cancelled = false;

    fetchSession()
      .then((session) => {
        if (cancelled) return;
        setAuth(
          session ? { status: "authenticated", user: session.user } : { status: "anonymous" },
        );
      })
      .catch(() => {
        if (!cancelled) setAuth({ status: "anonymous" });
      });

    fetchHealth()
      .then((next) => {
        if (!cancelled) setHealth(next);
      })
      .catch(() => {
        // No answer: no version and no mock badge, which is the honest state.
        if (!cancelled) setHealth(null);
      });

    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const onPopState = () => setRoute(readRoute());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    const onUnauthorized = () => {
      setAuth({ status: "anonymous" });
      setRoute("/login");
      window.history.replaceState(null, "", "/login");
    };

    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  useEffect(() => {
    if (window.location.pathname !== route) {
      window.history.replaceState(null, "", route);
    }
  }, [route]);

  useEffect(() => {
    if (auth.status === "authenticated" && route === "/login") {
      navigate("/exclaves", { replace: true });
    }
  }, [auth.status, route, navigate]);

  useEffect(() => {
    const title =
      auth.status === "authenticated" && isShellRoute(route)
        ? `${ROUTE_TITLES[route]} · Muzzle`
        : "Sign in · Muzzle";
    document.title = title;
  }, [auth.status, route]);

  const handleLogout = useCallback(async () => {
    let confirmed = true;
    try {
      await apiLogout();
    } catch (error) {
      confirmed = false;
      // Both failures leave this browser signed out, but the cookie may still
      // be live on the server — "your session has ended" would be a claim the
      // gateway never made.
      notify(
        "Sign out failed",
        apiErrorStatus(error) === null
          ? "The server could not be reached. You were signed out in this browser."
          : "The gateway did not confirm it. You were signed out in this browser; check the session on the host.",
        "error",
      );
    }

    setAuth({ status: "anonymous" });
    setMenuOpen(false);
    navigate("/login", { replace: true });
    if (confirmed) notify("Signed out", "Your gateway session has ended.", "info");
  }, [navigate, notify]);

  // The toasts that matter most are the ones fired while the screen is
  // changing — "signed out", "sign out failed" — so the viewport is rendered
  // once, above whichever screen is current, not inside the shell.
  const viewport = <ToastViewport toasts={toasts} onDismiss={dismissToast} />;

  if (auth.status === "checking") {
    return (
      <>
        <BootScreen />
        {viewport}
      </>
    );
  }

  const mockApi = health?.mock ?? false;

  if (auth.status === "anonymous") {
    return (
      <>
        <LoginPage
          version={health?.version ?? null}
          theme={theme}
          onAuthenticated={(user) => {
            // Switch the route in the same batch as the auth state: otherwise
            // the first authenticated render still has route === "/login",
            // ExclavesPage mounts once under key="/login" and remounts (double
            // GET /api/exclaves) when the effect below navigates to /exclaves.
            setAuth({ status: "authenticated", user });
            if (route === "/login") navigate("/exclaves", { replace: true });
          }}
        />
        {viewport}
      </>
    );
  }

  // The shell renders signed-in pages only. A `/login` route survives exactly
  // one frame — the effect above replaces it — and both the title and the body
  // have to read the same route, or that frame shows a title from one page and
  // the table of another.
  const shellRoute: ShellRoute = isShellRoute(route) ? route : "/exclaves";

  return (
    <AdminLiveProvider>
      <div className="app-shell">
        <a className="skip-link" href="#main-content">
          Skip to main content
        </a>
        <ConnectedSidebar
          path={shellRoute}
          user={auth.user}
          mockApi={mockApi}
          version={health?.version ?? null}
          commit={health?.commit ?? null}
          menuOpen={menuOpen}
          onNavigate={(path) => navigate(toAppRoute(path))}
          onLogout={() => void handleLogout()}
          onCloseMenu={() => setMenuOpen(false)}
        />
        <ApprovalLiveNotifier route={shellRoute} notify={addToast} onReview={openApprovals} />

        <div className="app-main" inert={menuOpen ? true : undefined}>
          <Topbar
            title={ROUTE_TITLES[shellRoute]}
            mockApi={mockApi}
            theme={theme}
            menuOpen={menuOpen}
            onOpenMenu={() => setMenuOpen(true)}
            menuButtonRef={menuButtonRef}
          />
          <main className="app-content" id="main-content" tabIndex={-1}>
            {/* Kept inside the shell: a page that fails to render must not
                take the navigation with it, and following a nav item remounts
                this subtree, which clears the failure. */}
            <div className="page-transition" key={shellRoute}>
              <ErrorBoundary>
                {shellRoute === "/secrets" ? (
                  <SecretsPage notify={notify} />
                ) : shellRoute === "/sources" ? (
                  <SourcesPage />
                ) : shellRoute === "/logs" ? (
                  <LogsPage />
                ) : shellRoute === "/approvals" ? (
                  <ApprovalsPage notify={notify} />
                ) : shellRoute === "/browser" ? (
                  <BrowserPage notify={notify} />
                ) : (
                  <ExclavesPage notify={notify} mockApi={mockApi} />
                )}
              </ErrorBoundary>
            </div>
          </main>
        </div>

        {viewport}
      </div>
    </AdminLiveProvider>
  );
}

function BootScreen() {
  return (
    <div className="boot">
      <span className="boot__mark">
        <LogoMark size={30} />
      </span>
      <span className="boot__label">Muzzle</span>
      <span className="boot__bar">
        <span />
      </span>
    </div>
  );
}

/**
 * The sidebar wired to the live pending-approval count. It must sit inside
 * `AdminLiveProvider` (the shell renders it there), so the pure `Sidebar`
 * keeps taking the count as a prop and its tests stay provider-free.
 */
function ConnectedSidebar(props: React.ComponentProps<typeof Sidebar>) {
  const live = useAdminLive();
  return <Sidebar {...props} pendingCount={live.pendingApprovals.length} />;
}

/**
 * Live approval notifications (0.10.0 PR 4): a newly created operation that
 * is waiting for a human raises an info toast with a Review action while the
 * operator is on another page. Three filters keep the console quiet: sync
 * `always` operations and events already past `waiting_human` never toast
 * (the shared `isPendingApproval` predicate), each operation toasts at most
 * once (a re-delivered event must not stack duplicates), and the approvals
 * page itself stays silent — its queue updates live in place.
 */
function ApprovalLiveNotifier({
  route,
  notify,
  onReview,
}: {
  route: Route;
  notify: (
    title: string,
    message: string | undefined,
    tone: ToastTone,
    action?: ToastAction,
  ) => void;
  onReview: () => void;
}) {
  const live = useAdminLive();
  // The subscription is stable; the current route is read through a ref so a
  // navigation never re-subscribes mid-event.
  const routeRef = useRef(route);
  routeRef.current = route;
  /** operationIds already toasted; a re-delivered created event must not stack. */
  const toasted = useRef(new Set<string>());

  useEffect(() => {
    return live.subscribe((event) => {
      if (event.type !== "operation.created") return;
      const operation = event.operation;
      if (!isAdminOperationProjection(operation)) return;
      if (!isPendingApproval(operation)) return;
      if (routeRef.current === "/approvals") return;
      if (toasted.current.has(operation.operationId)) return;
      // Bound the dedup memory: a very long session forgets the oldest ids.
      if (toasted.current.size >= 256) toasted.current.clear();
      toasted.current.add(operation.operationId);
      notify("Approval requested", operation.summary, "info", {
        label: "Review",
        onClick: onReview,
      });
    });
  }, [live.subscribe, notify, onReview]);

  return null;
}

export default App;
