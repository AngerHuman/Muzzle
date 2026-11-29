import { useCallback, useEffect, useRef, useState } from "react";
import {
  ApiError,
  logout as apiLogout,
  fetchHealth,
  fetchSession,
  UNAUTHORIZED_EVENT,
} from "./api";
import { Sidebar } from "./components/Sidebar";
import { type Notify, type ToastItem, ToastViewport } from "./components/Toast";
import { Topbar } from "./components/Topbar";
import { LogoMark } from "./icons";
import { ExclavesPage } from "./pages/ExclavesPage";
import { LoginPage } from "./pages/LoginPage";
import { LogsPage } from "./pages/LogsPage";
import { SecretsPage } from "./pages/SecretsPage";
import { SourcesPage } from "./pages/SourcesPage";
import { AdminLiveProvider } from "./shared/admin-live";
import type { SessionUser } from "./shared/types";
import "./index.css";

type AuthState =
  | { status: "checking" }
  | { status: "anonymous" }
  | { status: "authenticated"; user: SessionUser };

type Route = "/login" | "/exclaves" | "/secrets" | "/sources" | "/logs";

const routeTitles: Record<Exclude<Route, "/login">, string> = {
  "/exclaves": "Exclaves",
  "/secrets": "Secrets",
  "/sources": "Sources",
  "/logs": "Logs",
};

function readRoute(): Route {
  const path = (window.location.pathname.replace(/\/+$/, "") || "/").toLowerCase();
  if (path === "/secrets") return "/secrets";
  if (path === "/sources") return "/sources";
  if (path === "/logs") return "/logs";
  if (path === "/login") return "/login";
  return "/exclaves";
}

/**
 * Maps a navigation click onto the known routes. The known set is derived from
 * `routeTitles`, so a nav item without a title cannot navigate the shell to a
 * route with no page.
 */
const knownRoutes: readonly string[] = Object.keys(routeTitles);

function toAppRoute(path: string): Route {
  return knownRoutes.includes(path) ? (path as Route) : "/exclaves";
}

export function App() {
  const [auth, setAuth] = useState<AuthState>({ status: "checking" });
  const [route, setRoute] = useState<Route>(readRoute);
  const [menuOpen, setMenuOpen] = useState(false);
  const [mockApi, setMockApi] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastId = useRef(0);

  const dismissToast = useCallback((id: number) => {
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const notify = useCallback<Notify>((title, message, tone = "info") => {
    toastId.current += 1;
    const id = toastId.current;

    setToasts((current) => [...current, { id, title, message, tone }]);
    window.setTimeout(() => {
      setToasts((current) => current.filter((toast) => toast.id !== id));
    }, 4_200);
  }, []);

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

    return () => {
      cancelled = true;
    };
  }, []);

  // The mock badge is a health fact, not a constant: a real server reports
  // `mock: false` and the pill/card stay hidden.
  useEffect(() => {
    if (auth.status !== "authenticated") return;

    let cancelled = false;
    fetchHealth()
      .then((health) => {
        if (!cancelled) setMockApi(health.mock);
      })
      .catch(() => {
        if (!cancelled) setMockApi(false);
      });

    return () => {
      cancelled = true;
    };
  }, [auth.status]);

  useEffect(() => {
    const onPopState = () => setRoute(readRoute());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    if (!menuOpen) return;

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMenuOpen(false);
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [menuOpen]);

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
      auth.status === "authenticated" && route !== "/login"
        ? `${routeTitles[route]} · Muzzle`
        : "Sign in · Muzzle";
    document.title = title;
  }, [auth.status, route]);

  const handleLogout = useCallback(async () => {
    try {
      await apiLogout();
    } catch (error) {
      if (!(error instanceof ApiError)) {
        notify("Sign out failed", "The local session was cleared anyway.", "error");
      }
    }

    setAuth({ status: "anonymous" });
    setMenuOpen(false);
    navigate("/login", { replace: true });
    notify("Signed out", "Your gateway session has ended.", "info");
  }, [navigate, notify]);

  if (auth.status === "checking") {
    return <BootScreen />;
  }

  if (auth.status === "anonymous") {
    return (
      <LoginPage
        onAuthenticated={(user) => {
          // Switch the route in the same batch as the auth state: otherwise
          // the first authenticated render still has route === "/login",
          // ExclavesPage mounts once under key="/login" and remounts (double
          // GET /api/exclaves) when the effect below navigates to /exclaves.
          setAuth({ status: "authenticated", user });
          if (route === "/login") navigate("/exclaves", { replace: true });
        }}
      />
    );
  }

  return (
    <AdminLiveProvider>
      <div className="app-shell">
        <Sidebar
          path={route}
          user={auth.user}
          mockApi={mockApi}
          menuOpen={menuOpen}
          onNavigate={(path) => navigate(toAppRoute(path))}
          onLogout={() => void handleLogout()}
          onCloseMenu={() => setMenuOpen(false)}
        />

        <div className="app-main">
          <Topbar
            title={route === "/login" ? "Exclaves" : routeTitles[route]}
            mockApi={mockApi}
            onOpenMenu={() => setMenuOpen(true)}
          />
          <main className="app-content">
            <div className="page-transition" key={route}>
              {route === "/secrets" ? (
                <SecretsPage notify={notify} />
              ) : route === "/sources" ? (
                <SourcesPage />
              ) : route === "/logs" ? (
                <LogsPage />
              ) : (
                <ExclavesPage notify={notify} />
              )}
            </div>
          </main>
        </div>

        <ToastViewport toasts={toasts} onDismiss={dismissToast} />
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

export default App;
