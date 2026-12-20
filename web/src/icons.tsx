import type { ReactNode } from "react";

export type IconName =
  | "alert"
  | "check"
  | "check-circle"
  | "chevron-down"
  | "clock"
  | "download"
  | "edit"
  | "exclaves"
  | "eye"
  | "filter"
  | "globe"
  | "info"
  | "key"
  | "lock"
  | "logout"
  | "menu"
  | "monitor"
  | "moon"
  | "pause"
  | "play"
  | "plus"
  | "refresh"
  | "search"
  | "server"
  | "shield"
  | "sun"
  | "terminal"
  | "trash"
  | "x";

/**
 * Data-driven icon set: circles as [cx, cy, r], rounded rects as
 * [x, y, width, height, rx], the rest as path `d` strings.
 */
const ICONS: Record<
  IconName,
  {
    circles: [number, number, number][];
    rects?: [number, number, number, number, number?][];
    paths: string[];
  }
> = {
  alert: { circles: [[12, 12, 9]], paths: ["M12 8v4.5", "M12 16h.01"] },
  check: { circles: [], paths: ["m5 12.5 4.5 4.5L19 7"] },
  "check-circle": { circles: [[12, 12, 9]], paths: ["m8 12.2 2.7 2.7 5.5-5.7"] },
  "chevron-down": { circles: [], paths: ["m6 9 6 6 6-6"] },
  clock: { circles: [[12, 12, 9]], paths: ["M12 7.5V12l3 2"] },
  download: { circles: [], paths: ["M12 3v11", "m7.5 9.5 4.5 4.5 4.5-4.5", "M5 20h14"] },
  edit: { circles: [], paths: ["M4 20h4l10-10a2.1 2.1 0 0 0-3-3L5 17v3Z", "m14.5 6.5 3 3"] },
  exclaves: {
    circles: [],
    paths: ["M21 8.5 12 3 3 8.5v7L12 21l9-5.5v-7Z", "m3.3 8.6 8.7 5.2 8.7-5.2", "M12 21v-7.2"],
  },
  eye: {
    circles: [[12, 12, 3]],
    paths: ["M2.5 12S6 5.8 12 5.8 21.5 12 21.5 12 18 18.2 12 18.2 2.5 12 2.5 12Z"],
  },
  filter: { circles: [], paths: ["M4 5h16l-6.5 7.5V19l-3 1.5v-8L4 5Z"] },
  globe: {
    circles: [[12, 12, 9]],
    paths: ["M3.5 12h17", "M12 3a14 14 0 0 1 0 18a14 14 0 0 1 0-18Z"],
  },
  info: { circles: [[12, 12, 9]], paths: ["M12 11v5", "M12 8h.01"] },
  key: { circles: [[8, 15, 4]], paths: ["m11 12 9-9", "m16.5 6.5 2 2", "m14 9 2 2"] },
  lock: {
    circles: [],
    rects: [[4.5, 10, 15, 10, 2.5]],
    paths: ["M8 10V7.5a4 4 0 0 1 8 0V10", "M12 14v2"],
  },
  logout: {
    circles: [],
    paths: ["M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4", "M14 8l4 4-4 4", "M18 12H9"],
  },
  menu: { circles: [], paths: ["M4 7h16", "M4 12h16", "M4 17h16"] },
  monitor: {
    circles: [],
    rects: [[3, 4, 18, 12, 2]],
    paths: ["M12 16v4", "M8 20h8"],
  },
  moon: { circles: [], paths: ["M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5a8.5 8.5 0 1 0 10.7 10.7Z"] },
  pause: {
    circles: [],
    rects: [
      [8.5, 7, 3, 10, 1.2],
      [14.5, 7, 3, 10, 1.2],
    ],
    paths: [],
  },
  play: { circles: [], paths: ["M9 7.5v9l7.5-4.5L9 7.5Z"] },
  plus: { circles: [], paths: ["M12 5v14", "M5 12h14"] },
  refresh: {
    circles: [],
    paths: [
      "M20 7v5h-5",
      "M4 17v-5h5",
      "M6.1 9A7 7 0 0 1 18.5 7.5L20 12",
      "M17.9 15A7 7 0 0 1 5.5 16.5L4 12",
    ],
  },
  search: { circles: [[10.5, 10.5, 6.5]], paths: ["m15.5 15.5 4.5 4.5"] },
  server: {
    circles: [],
    rects: [
      [3.5, 4, 17, 7, 2],
      [3.5, 13, 17, 7, 2],
    ],
    paths: ["M7 7.5h.01", "M7 16.5h.01", "M11 7.5h6", "M11 16.5h6"],
  },
  shield: {
    circles: [],
    paths: [
      "M12 3 20 6v5.5c0 4.8-3.4 8.2-8 9.5-4.6-1.3-8-4.7-8-9.5V6l8-3Z",
      "m8.8 11.8 2.2 2.2 4.3-4.5",
    ],
  },
  sun: {
    circles: [[12, 12, 4]],
    paths: [
      "M12 2.5v2",
      "M12 19.5v2",
      "M4.3 4.3l1.4 1.4",
      "M18.3 18.3l1.4 1.4",
      "M2.5 12h2",
      "M19.5 12h2",
      "M4.3 19.7l1.4-1.4",
      "M18.3 5.7l1.4-1.4",
    ],
  },
  terminal: {
    circles: [],
    rects: [[3, 4.5, 18, 15, 2.5]],
    paths: ["m7.5 9 3 3-3 3", "M13 15h3.5"],
  },
  trash: {
    circles: [],
    paths: [
      "M4 7h16",
      "M9.5 7V4.8h5V7",
      "M6.5 7l.9 12a1.6 1.6 0 0 0 1.6 1.5h6a1.6 1.6 0 0 0 1.6-1.5l.9-12",
      "M10.5 11v6",
      "M13.5 11v6",
    ],
  },
  x: { circles: [], paths: ["M6 6l12 12", "M18 6 6 18"] },
};

function iconBody(name: IconName): ReactNode {
  const { circles, rects = [], paths } = ICONS[name];
  return (
    <>
      {circles.map(([cx, cy, r]) => (
        <circle key={`c${cx}-${cy}-${r}`} cx={cx} cy={cy} r={r} />
      ))}
      {rects.map(([x, y, width, height, rx]) => (
        <rect
          key={`r${x}-${y}-${width}-${height}`}
          x={x}
          y={y}
          width={width}
          height={height}
          rx={rx}
        />
      ))}
      {paths.map((d) => (
        <path key={d} d={d} />
      ))}
    </>
  );
}

export function Icon({
  name,
  size = 18,
  strokeWidth = 1.7,
  className,
}: {
  name: IconName;
  size?: number;
  strokeWidth?: number;
  className?: string;
}) {
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {iconBody(name)}
    </svg>
  );
}

export function LogoMark({ size = 32, className }: { size?: number; className?: string }) {
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <path
        d="M16 2.8 27 9.2v10.2c0 .8-.4 1.5-1.1 1.9l-8.9 5.1c-.6.4-1.4.4-2 0l-8.9-5.1c-.7-.4-1.1-1.1-1.1-1.9V9.2L16 2.8Z"
        fill="var(--logo-bg, currentColor)"
        stroke="var(--logo-stroke, none)"
        strokeWidth={1.2}
      />
      <circle cx="16" cy="12.4" r="2.55" fill="var(--logo-cutout, #0a0c07)" />
      <path d="M15.05 13.6h1.9l.9 6.1h-3.7l.9-6.1Z" fill="var(--logo-cutout, #0a0c07)" />
    </svg>
  );
}
