import type { Vpn } from "../types";
// Horizontal tangents keep every segment between its samples, even next to zeros.
function curve(values: number[], max: number, base: number) {
  if (!values.some((v) => v > 0)) return "M0 " + base + " H560";
  if (values.length === 1)
    return "M0 " + (base - (values[0] / max) * (base - 6)) + " H560";
  const step = 560 / (values.length - 1);
  const ys = values.map((n) => +(base - (n / max) * (base - 6)).toFixed(2));
  return ys
    .map((y, i) => {
      if (i === 0) return "M0 " + y;
      const mid = +(step * (i - 0.5)).toFixed(2);
      return (
        "C" + [mid, ys[i - 1], mid, y, +(step * i).toFixed(2), y].join(" ")
      );
    })
    .join(" ");
}
export function TrafficChart({ vpn }: { vpn: Vpn }) {
  const samples = vpn.state.status === "connected" ? vpn.trafficHistory : [];
  const peak = samples.reduce((max, [up, down]) => Math.max(max, up, down), 0);
  return (
    <svg
      className="traffic-chart"
      viewBox="0 0 560 128"
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      {[6, 36, 66, 96, 126].map((y) => (
        <path key={y} d={"M0 " + y + " H560"} stroke="var(--line-soft)" />
      ))}
      {peak === 0 ? (
        <path
          className="baseline"
          d="M0 126 H560"
          stroke="var(--accent)"
          strokeWidth="2"
        />
      ) : (
        (["down", "up"] as const).map((key) => {
          const d = curve(
            samples.map((pair) => pair[key === "down" ? 1 : 0]),
            peak,
            126,
          );
          return (
            <g className={key} key={key}>
              <defs>
                <linearGradient id={key} x1="0" x2="0" y1="0" y2="1">
                  <stop stopColor="currentColor" stopOpacity=".32" />
                  <stop
                    offset="1"
                    stopColor="currentColor"
                    stopOpacity=".025"
                  />
                </linearGradient>
              </defs>
              <path d={d + " L560 126 H0 Z"} fill={"url(#" + key + ")"} />
              <path
                d={d}
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                vectorEffect="non-scaling-stroke"
              />
            </g>
          );
        })
      )}
    </svg>
  );
}
