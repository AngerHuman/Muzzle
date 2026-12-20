import type { ComponentPropsWithRef, ReactElement, ReactNode } from "react";
import { Icon, type IconName } from "../icons";

export type ButtonVariant = "primary" | "ghost" | "quiet" | "danger";
export type ButtonSize = "default" | "small";

export interface ButtonProps extends Omit<ComponentPropsWithRef<"button">, "type"> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Leading icon; dropped while `loading` shows the spinner instead. */
  icon?: IconName;
  loading?: boolean;
  type?: "button" | "submit" | "reset";
  children?: ReactNode;
}

export interface IconButtonProps extends Omit<ComponentPropsWithRef<"button">, "type"> {
  icon: IconName;
  /** Accessible name: an icon-only button has no text to announce. */
  label: string;
  size?: number;
  /** Swaps the icon for a small spinner and disables the button. */
  loading?: boolean;
  type?: "button" | "submit" | "reset";
}

function classes(...parts: Array<string | false | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

/**
 * The one button. Variants and sizes are the `button--*` classes that
 * `styles/primitives.css` already defines, so a call site stops composing
 * class names and the visual result stays the same.
 */
export function Button({
  variant = "primary",
  size = "default",
  icon,
  loading = false,
  className,
  children,
  disabled,
  type = "button",
  ...rest
}: ButtonProps): ReactElement {
  return (
    <button
      {...rest}
      className={classes(
        "button",
        `button--${variant}`,
        size === "small" && "button--small",
        className,
      )}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
    >
      {loading ? (
        <span className="spinner" />
      ) : icon ? (
        <Icon name={icon} size={size === "small" ? 14 : 16} />
      ) : null}
      {children}
    </button>
  );
}

/** Square icon-only button: same contract as `Button`, different CSS class. */
export function IconButton({
  icon,
  label,
  size = 17,
  loading = false,
  className,
  disabled,
  type = "button",
  ...rest
}: IconButtonProps): ReactElement {
  return (
    <button
      {...rest}
      className={classes("icon-button", className)}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      aria-label={label}
    >
      {loading ? <span className="spinner spinner--tiny" /> : <Icon name={icon} size={size} />}
    </button>
  );
}
