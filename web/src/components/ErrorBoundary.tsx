import { Component, type ErrorInfo, type ReactNode } from "react";
import { InlineError } from "./Ui";

interface Props {
  children: ReactNode;
  /** What the retry button does; a full reload by default. */
  onRetry?: () => void;
}

interface State {
  error: Error | null;
  /** Bumped by a retry so the children mount again from scratch. */
  attempt: number;
}

/**
 * The last line between a render error and a white screen. React unmounts the
 * whole tree when a render throws, so without a boundary one bad field leaves
 * an empty page and nothing to click.
 *
 * Two places use it: around the page area (the shell, the navigation and the
 * error stay usable — following a nav item remounts the subtree and clears the
 * failure) and around the app in `frontend.tsx` (nothing above it to fall back
 * on).
 */
export class ErrorBoundary extends Component<Props, State> {
  override state: State = { error: null, attempt: 0 };

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    // The console is the only reporter this app has; a swallowed error would
    // be a blank page nobody can explain.
    console.error("render failed", error, info.componentStack);
  }

  private retry = (): void => {
    this.setState((current) => ({ error: null, attempt: current.attempt + 1 }));
    this.props.onRetry?.();
  };

  override render(): ReactNode {
    const { error } = this.state;
    if (!error) {
      // Keying the children on the attempt is what makes a retry a retry: the
      // failed tree is thrown away instead of being handed the same props.
      return <div key={this.state.attempt}>{this.props.children}</div>;
    }

    return (
      <div className="page">
        <div className="panel">
          <div className="panel__padded">
            <InlineError
              message={`${error.message || "The page failed to render."} This view could not be drawn; a reload usually clears it.`}
              onRetry={this.retry}
            />
          </div>
        </div>
      </div>
    );
  }
}
