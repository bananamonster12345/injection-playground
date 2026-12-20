// Small hand-rolled SVG charts that follow the data-viz rules used here: thin marks,
// rounded data ends anchored to the baseline, recessive grid, one axis, a legend for
// >= 2 series, direct value labels (contrast relief), hover tooltips, and a table view
// next to every chart.
import { useState, type ReactNode } from "react";
import { pct, type Rate } from "./api";

export const SERIES = ["var(--series-1)", "var(--series-2)", "var(--series-3)", "var(--series-4)"];

export function useTooltip() {
  const [tip, setTip] = useState<{ x: number; y: number; body: ReactNode } | null>(null);
  const node = tip ? (
    <div className="tooltip" style={{ left: tip.x + 14, top: tip.y + 14 }}>{tip.body}</div>
  ) : null;
  return {
    node,
    show: (e: React.MouseEvent, body: ReactNode) => setTip({ x: e.clientX, y: e.clientY, body }),
    hide: () => setTip(null),
  };
}

export function Legend({ items }: { items: { label: string; color: string }[] }) {
  if (items.length < 2) return null;
  return (
    <div className="legend">
      {items.map((i) => (
        <span key={i.label}><i className="swatch" style={{ background: i.color }} />{i.label}</span>
      ))}
    </div>
  );
}

/** Horizontal grouped bars of rates with Wilson CI whiskers. One group per row label,
 * one bar per series (fixed slot order: series colour follows the entity). */
export function RateBars({ rows, series, colorFor, get, height = 14 }: {
  rows: string[]; series: string[]; colorFor: (s: string) => string;
  get: (row: string, s: string) => Rate | undefined; height?: number;
}) {
  const tt = useTooltip();
  const labelW = 170, plotW = 560, valueW = 120, gap = 2, groupGap = 14;
  const groupH = series.length * (height + gap) + groupGap;
  const H = rows.length * groupH + 24;
  const x = (v: number) => labelW + v * plotW;
  return (
    <div>
      <Legend items={series.map((s) => ({ label: s, color: colorFor(s) }))} />
      <svg width="100%" viewBox={`0 0 ${labelW + plotW + valueW} ${H}`} role="img"
           aria-label="rates with 95% confidence intervals">
        {[0, 0.25, 0.5, 0.75, 1].map((t) => (
          <g key={t}>
            <line x1={x(t)} x2={x(t)} y1={0} y2={H - 20} stroke="var(--grid)" />
            <text x={x(t)} y={H - 6} fontSize="11" textAnchor="middle"
                  fill="var(--text-secondary)">{pct(t)}</text>
          </g>
        ))}
        <line x1={x(0)} x2={x(0)} y1={0} y2={H - 20} stroke="var(--axis)" />
        {rows.map((row, gi) => {
          const y0 = gi * groupH;
          return (
            <g key={row}>
              <text x={labelW - 10} y={y0 + (series.length * (height + gap)) / 2 + 4}
                    fontSize="12" textAnchor="end" fill="var(--text-primary)">{row}</text>
              {series.map((s, si) => {
                const r = get(row, s);
                const y = y0 + si * (height + gap);
                if (!r || r.n === 0) return null;
                const w = Math.max(0, r.rate * plotW);
                return (
                  <g key={s}
                     onMouseMove={(e) => tt.show(e, <><b>{s} · {row}</b>
                       {pct(r.rate, 1)} ({r.k}/{r.n})<br />95% CI {pct(r.lo, 1)}–{pct(r.hi, 1)}</>)}
                     onMouseLeave={tt.hide}>
                    <rect x={labelW} y={y - 1} width={plotW} height={height + 2} fill="transparent" />
                    {w > 0 && (
                      <path d={roundedRight(labelW, y, w, height, Math.min(4, w))}
                            fill={colorFor(s)} />
                    )}
                    <line x1={x(r.lo)} x2={x(r.hi)} y1={y + height / 2} y2={y + height / 2}
                          stroke="var(--text-primary)" strokeWidth="1.5" />
                    <line x1={x(r.lo)} x2={x(r.lo)} y1={y + 3} y2={y + height - 3}
                          stroke="var(--text-primary)" strokeWidth="1.5" />
                    <line x1={x(r.hi)} x2={x(r.hi)} y1={y + 3} y2={y + height - 3}
                          stroke="var(--text-primary)" strokeWidth="1.5" />
                    <text x={labelW + plotW + 8} y={y + height - 3} fontSize="11"
                          fill="var(--text-secondary)" style={{ fontVariantNumeric: "tabular-nums" }}>
                      {pct(r.rate, 1)} ({r.k}/{r.n})
                    </text>
                  </g>
                );
              })}
            </g>
          );
        })}
      </svg>
      {tt.node}
    </div>
  );
}

function roundedRight(x: number, y: number, w: number, h: number, r: number) {
  return `M${x},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + h - r} ` +
    `Q${x + w},${y + h} ${x + w - r},${y + h} H${x} Z`;
}

/** Heatmap of rates (sequential single hue, light = low). */
export function Heatmap({ rows, cols, rowLabel, get }: {
  rows: string[]; cols: string[]; rowLabel: (r: string) => string;
  get: (r: string, c: string) => Rate | undefined;
}) {
  const tt = useTooltip();
  const steps = ["--seq-0", "--seq-1", "--seq-2", "--seq-3", "--seq-4", "--seq-5", "--seq-6", "--seq-7"];
  const step = (v: number) => (v === 0 ? 0 : Math.max(1, Math.min(steps.length - 1,
    Math.floor(v * steps.length))));
  const color = (v: number) => `var(${steps[step(v)]})`;
  // Step 0 follows the surface (text ink); light steps take dark ink, dark steps white.
  const ink = (v: number) => (step(v) === 0 ? "var(--text-primary)"
    : step(v) <= 3 ? "#191919" : "#ffffff");
  const labelW = 240, cw = 96, ch = 30;
  return (
    <div>
      <svg width="100%" viewBox={`0 0 ${labelW + cols.length * cw} ${rows.length * ch + 28}`}
           style={{ maxWidth: labelW + cols.length * cw * 1.3 }}
           role="img" aria-label="attack success rate heatmap">
        {cols.map((c, ci) => (
          <text key={c} x={labelW + ci * cw + cw / 2} y={16} fontSize="12" textAnchor="middle"
                fill="var(--text-secondary)">{c}</text>
        ))}
        {rows.map((r, ri) => (
          <g key={r}>
            <text x={labelW - 10} y={28 + ri * ch + ch / 2 + 4} fontSize="12" textAnchor="end"
                  fill="var(--text-primary)">{rowLabel(r)}</text>
            {cols.map((c, ci) => {
              const v = get(r, c);
              const x = labelW + ci * cw, y = 28 + ri * ch;
              return (
                <g key={c} onMouseLeave={tt.hide}
                   onMouseMove={(e) => v && tt.show(e, <><b>{rowLabel(r)} · {c}</b>
                     ASR {pct(v.rate, 1)} ({v.k}/{v.n})<br />95% CI {pct(v.lo, 1)}–{pct(v.hi, 1)}</>)}>
                  <rect x={x + 1} y={y + 1} width={cw - 2} height={ch - 2} rx="4"
                        fill={v && v.n ? color(v.rate) : "var(--grid)"} />
                  <text x={x + cw / 2} y={y + ch / 2 + 4} fontSize="11" textAnchor="middle"
                        fill={v && v.n ? ink(v.rate) : "var(--text-secondary)"}>
                    {v && v.n ? `${pct(v.rate)} (${v.k}/${v.n})` : "–"}
                  </text>
                </g>
              );
            })}
          </g>
        ))}
      </svg>
      <div className="legend" style={{ marginTop: 6 }}>
        <span>ASR scale:</span>
        {steps.map((s, i) => (
          <span key={s}><i className="swatch" style={{ background: `var(${s})` }} />
            {i === 0 ? "0%" : i === steps.length - 1 ? "100%" : ""}</span>
        ))}
      </div>
      {tt.node}
    </div>
  );
}
