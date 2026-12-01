import type { ComponentPropsWithRef, ReactElement } from "react";
import { Icon } from "../icons";

export interface SelectWrapProps extends ComponentPropsWithRef<"select"> {
  /** Chevron size; the filter row uses the smaller one. */
  iconSize?: number;
}

/**
 * A `<select>` plus the chevron the native control does not draw. Every prop
 * goes to the element itself, so the call site keeps its own `id`,
 * `aria-label` and `onChange`; only the wrapper and the icon are shared.
 */
export function SelectWrap({
  iconSize = 16,
  className,
  children,
  ...rest
}: SelectWrapProps): ReactElement {
  return (
    <div className="select-wrap">
      <select {...rest} className={className ? `select ${className}` : "select"}>
        {children}
      </select>
      <Icon name="chevron-down" size={iconSize} />
    </div>
  );
}
