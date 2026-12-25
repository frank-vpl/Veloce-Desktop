/*
 * Visual components: earth backdrop, flags and traffic indicators.
 *
 * Presentational only: the dotted-earth backdrop, country flags, the
 * traffic graph and the up/down metrics. No state or backend calls.
 */
import { memo, useState } from "react";
import { ArrowDown, ArrowUp, Globe2, Timer } from "lucide-react";
import dots from "./earth.json";
import { flag, bytes } from "./model";
/** Dotted-earth backdrop behind the home screen. */
export const Earth = memo(function Earth({
  motion = true,
}: {
  motion?: boolean;
}) {
  return (
    <svg className="earth" viewBox="0 0 640 520" fill="none" aria-hidden>
      <defs>
        <radialGradient id="sphere" cx=".62" cy=".35" r=".7">
          <stop stopColor="#9385ff" stopOpacity=".04" />
          <stop offset=".74" stopColor="#9884ff" stopOpacity=".12" />
          <stop offset="1" stopColor="#8fa9ff" stopOpacity=".38" />
        </radialGradient>
        <linearGradient id="mesh" x1="0%" y1="0%" x2="95%" y2="60%">
          <stop stopColor="#70e0ec" />
          <stop offset=".64" stopColor="#c1b6ff" />
          <stop offset="1" stopColor="#8684ec" />
        </linearGradient>
        <linearGradient id="edge">
          <stop stopColor="#abdaff" stopOpacity=".6" />
          <stop offset=".45" stopColor="#7863fc" stopOpacity=".04" />
          <stop offset="1" stopColor="#957cff" stopOpacity=".45" />
        </linearGradient>
      </defs>
      <g transform="translate(70 10) rotate(-17 250 250)">
        <circle
          cx="250"
          cy="250"
          r="248"
          fill="url(#sphere)"
          stroke="url(#edge)"
          strokeWidth="1.5"
        />
        <g>
          {motion && (
            <animateTransform
              attributeName="transform"
              type="rotate"
              from="0 250 250"
              to="360 250 250"
              dur="45s"
              repeatCount="indefinite"
            />
          )}
          <g stroke="url(#edge)" opacity=".37">
          {[85, 160, 217].map((rx) => (
            <ellipse key={rx} cx="250" cy="250" rx={rx} ry="248" />
          ))}
          {[-180, -120, -60, 0, 60, 120, 180].map((y) => (
            <ellipse
              key={y}
              cx="250"
              cy={250 + y}
              rx={Math.sqrt(248 ** 2 - y ** 2)}
              ry="18"
            />
          ))}
        </g>
        <g fill="url(#mesh)">
          {dots.map(([x, y, a], i) => (
            <circle
              key={i}
              cx={x}
              cy={y}
              r={1.18 + a * 1.35}
              opacity={a * 0.79}
            />
          ))}
          </g>
        </g>
      </g>
      <g stroke="url(#edge)" strokeWidth="1.3">
        <ellipse
          transform="rotate(-24 320 260)"
          cx="320"
          cy="260"
          rx="322"
          ry="106"
        />
        <ellipse
          transform="rotate(29 320 260)"
          cx="320"
          cy="260"
          rx="309"
          ry="110"
          strokeDasharray="4 6"
        />
        <path d="M92 235 Q220 48 423 158 T578 300" />
        <path d="M91 245 Q210 440 467 307 T570 160" />
      </g>
      {[
        [92, 235],
        [457, 178],
        [468, 306],
        [146, 365],
        [197, 158],
        [543, 231],
      ].map(([x, y], i) => (
        <g
          key={i}
          transform={"translate(" + x + " " + y + ")"}
          className="beacon"
          style={{ animationDelay: i * -0.45 + "s" }}
        >
          <circle r="13" fill="#a898ff" opacity=".17" />
          <circle r="7" stroke="#cfcbff" />
          <circle r="3.5" fill="#ecedff" />
        </g>
      ))}
    </svg>
  );
});
/** Country flag for a server name, or the exit country when known. */
export function Flag({
  name,
  country: exitCountry,
  globeOnly = false,
}: {
  name: string;
  /*
   * Exit-location country code (Home card while connected): wins
   * over the flag guessed from the server name. globeOnly shows
   * just the globe until the exit location is known.
   */
  country?: string;
  globeOnly?: boolean;
}) {
  const country = globeOnly
    ? ""
    : exitCountry && /^[a-z]{2}$/i.test(exitCountry)
      ? exitCountry.toLowerCase()
      : flag(name);
  const [broken, setBroken] = useState("");
  return (
    <span className="flag">
      {/^[a-z]{2}$/.test(country) && broken !== country ? (
        <img
          src={"./flags/" + country + ".svg"}
          alt=""
          onError={() => setBroken(country)}
        />
      ) : (
        <Globe2 size={20} />
      )}
    </span>
  );
}
export const clean = (name: string) => name.replace(/[🇦-🇿]{2}/gu, "").trim();
/** Sparkline of recent traffic samples. */
export function Graph({
  points,
  color,
  id,
}: {
  points: number[];
  color: string;
  id: string;
}) {
  const high = Math.max(...points, 1);
  const p = points.map((v, i) => [
    (i / (points.length - 1)) * 150,
    36 - (v / high) * 31,
  ]);
  let d = "M0 " + p[0][1];
  for (let i = 1; i < p.length; i++) {
    const [x, y] = p[i],
      [a, b] = p[i - 1];
    d +=
      " C" +
      (x + a) / 2 +
      " " +
      b +
      " " +
      (x + a) / 2 +
      " " +
      y +
      " " +
      x +
      " " +
      y;
  }
  return (
    <svg
      className="chart"
      viewBox="0 0 150 40"
      preserveAspectRatio="none"
      aria-hidden
    >
      <defs>
        <linearGradient id={id} x2="0" y2="1">
          <stop stopColor={color} stopOpacity=".32" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={d + " L150 40 H0 Z"} fill={"url(#" + id + ")"} />
      <path
        d={d}
        stroke={color}
        strokeWidth="1.9"
        fill="none"
        vectorEffect="non-scaling-stroke"
        strokeLinecap="round"
      />
    </svg>
  );
}
/** One labelled up/down traffic figure with its unit. */
export function Metric({
  name,
  i,
  total,
  history,
  onClick,
  title,
  disabled,
}: {
  name: string;
  i: number;
  total: number;
  history: number[];
  /* Latency metric on Home: click re-tests the connected config. */
  onClick?: () => void;
  title?: string;
  disabled?: boolean;
}) {
  const Icon = [ArrowDown, ArrowUp, Timer][i];
  const color = ["var(--mint)", "var(--accent)", "var(--gold)"][i];
  const [value, unit] =
    i === 2
      ? [total > 0 ? total : total === 0 ? "…" : "—", "ms"]
      : bytes(history[history.length - 1]);
  const Tag = onClick ? "button" : "div";
  return (
    <Tag
      className="metric"
      {...(onClick
        ? { onClick, title, "aria-label": title, disabled }
        : {})}
    >
      <div>
        <small>
          <Icon size={16} color={color} strokeWidth={2.2} />
          {name}
        </small>
        <b dir="ltr">
          {value}{" "}
          <span>
            {unit}
            {i !== 2 ? "/s" : ""}
          </span>
        </b>
      </div>
      {i !== 2 ? (
        <div className="spark">
          <Graph points={history} color={color} id={"paint" + i} />
          <small dir="ltr">{bytes(total).join(" ")}</small>
        </div>
      ) : (
        <div className="bars" aria-hidden>
          {[8, 14, 20, 26, 32].map((h, i) => (
            <i
              key={i}
              style={{
                height: h,
                opacity:
                  total > 0 && i < Math.max(1, 5 - Math.floor(total / 85))
                    ? 1
                    : 0.18,
              }}
            />
          ))}
        </div>
      )}
    </Tag>
  );
}
