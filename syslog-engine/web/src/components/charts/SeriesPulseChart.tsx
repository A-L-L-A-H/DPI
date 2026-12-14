import { useState } from 'react';
import type { SeriesPoint } from '@/api';
import { Button } from '@/components/ui/button';
import { Table, TableCell, TableHead, TableHeaderCell, TableRow, TableWrap } from '@/components/ui/table';

interface SeriesPulseChartProps {
  points: SeriesPoint[];
  title: string;
}

export function SeriesPulseChart({ points, title }: SeriesPulseChartProps) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [showTable, setShowTable] = useState(false);

  if (!points || points.length === 0) {
    return (
      <div className="flex h-44 flex-col items-center justify-center rounded-[5px] border-2 border-dashed border-[#2C2F3A] bg-[#0D0E12] text-xs text-[#9E9A8E]">
        <span>No time-series buckets in selected window.</span>
        <span className="mt-1 font-mono-tech text-[11px] text-[#78746B]">Waiting for syslog/DNS events...</span>
      </div>
    );
  }

  const width = 620;
  const height = 210;
  const padL = 44;
  const padR = 52;
  const padT = 18;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const maxY = Math.max(1, ...points.map((p) => p.total));
  const stepX = points.length > 1 ? plotW / (points.length - 1) : 0;

  const xAt = (i: number) => (points.length === 1 ? padL + plotW / 2 : padL + i * stepX);
  const yAt = (val: number) => padT + plotH - (val / maxY) * plotH;

  const totalLine = points.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(p.total).toFixed(1)}`).join(' ');
  const threatLine = points.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(p.threats).toFixed(1)}`).join(' ');

  const last = points[points.length - 1];
  const lastX = xAt(points.length - 1);
  const activeIdx = hoverIdx !== null && hoverIdx < points.length ? hoverIdx : null;
  const activePt = activeIdx !== null ? points[activeIdx] : null;

  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-4 text-xs font-bold">
          <span className="inline-flex items-center gap-1.5 text-[#F4F1EA]">
            <span className="inline-block h-2.5 w-2.5 rounded-[2px] bg-[#64A620]" />
            Queries ({points.reduce((a, b) => a + b.total, 0).toLocaleString()})
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#F4F1EA]">
            <span className="inline-block h-2.5 w-2.5 rounded-[2px] bg-[#FF4785]" />
            Threats ({points.reduce((a, b) => a + b.threats, 0).toLocaleString()})
          </span>
        </div>
        <Button type="button" size="sm" variant="outline" onClick={() => setShowTable((v) => !v)}>
          {showTable ? 'Chart' : 'Table'}
        </Button>
      </div>

      {showTable ? (
        <TableWrap className="max-h-52 overflow-y-auto">
          <Table>
            <TableHead>
              <TableRow>
                <TableHeaderCell>Minute (UTC)</TableHeaderCell>
                <TableHeaderCell className="text-right">Queries</TableHeaderCell>
                <TableHeaderCell className="text-right">Threats</TableHeaderCell>
                <TableHeaderCell className="text-right">Benign</TableHeaderCell>
              </TableRow>
            </TableHead>
            <tbody>
              {points.map((pt) => (
                <TableRow key={pt.bucket}>
                  <TableCell className="font-mono-tech">{pt.bucket}</TableCell>
                  <TableCell className="text-right font-mono-tech font-bold">{pt.total}</TableCell>
                  <TableCell className="text-right font-mono-tech">{pt.threats}</TableCell>
                  <TableCell className="text-right font-mono-tech">{pt.benign}</TableCell>
                </TableRow>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      ) : (
        <div className="relative">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="h-52 w-full select-none overflow-visible"
            role="img"
            aria-label={title}
            onMouseLeave={() => setHoverIdx(null)}
          >
            {[0, 0.5, 1].map((frac) => {
              const y = padT + plotH - frac * plotH;
              const tick = Math.round(frac * maxY);
              return (
                <g key={frac}>
                  <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="#252834" strokeDasharray={frac === 0 ? undefined : '3 3'} />
                  <text x={padL - 8} y={y + 4} textAnchor="end" fill="#9E9A8E" fontSize="10" className="font-mono-tech">
                    {tick}
                  </text>
                </g>
              );
            })}

            {points.length > 1 && (
              <>
                <path
                  d={`${totalLine} L${lastX.toFixed(1)},${(padT + plotH).toFixed(1)} L${xAt(0).toFixed(1)},${(padT + plotH).toFixed(1)} Z`}
                  fill="#64A620"
                  fillOpacity="0.14"
                />
                <path d={totalLine} fill="none" stroke="#64A620" strokeWidth="2.4" strokeLinejoin="round" />
                <path d={threatLine} fill="none" stroke="#FF4785" strokeWidth="2.4" strokeLinejoin="round" />
              </>
            )}

            {points.map((pt, i) => {
              const cx = xAt(i);
              const isHover = activeIdx === i;
              return (
                <g key={pt.bucket}>
                  <rect
                    x={cx - Math.max(12, stepX / 2)}
                    y={padT}
                    width={Math.max(24, stepX || 24)}
                    height={plotH}
                    fill="transparent"
                    onMouseEnter={() => setHoverIdx(i)}
                  />
                  {(isHover || points.length === 1) && (
                    <>
                      <line x1={cx} y1={padT} x2={cx} y2={padT + plotH} stroke="#C8FF2E" strokeWidth="1" strokeDasharray="3 3" />
                      <circle cx={cx} cy={yAt(pt.total)} r={4.5} fill="#64A620" stroke="#111216" strokeWidth="2" />
                      <circle cx={cx} cy={yAt(pt.threats)} r={4.5} fill="#FF4785" stroke="#111216" strokeWidth="2" />
                    </>
                  )}
                </g>
              );
            })}

            {/* Direct end labels + start/end timestamps */}
            <text x={lastX + 6} y={yAt(last.total) + 4} fill="#F4F1EA" fontSize="11" fontWeight="700" className="font-mono-tech">
              {last.total}
            </text>
            {Math.abs(yAt(last.total) - yAt(last.threats)) > 14 && (
              <text x={lastX + 6} y={yAt(last.threats) + 4} fill="#F4F1EA" fontSize="11" fontWeight="700" className="font-mono-tech">
                {last.threats}
              </text>
            )}
            <text x={xAt(0)} y={height - 6} textAnchor="start" fill="#9E9A8E" fontSize="10" className="font-mono-tech">
              {points[0].bucket}
            </text>
            {points.length > 1 && (
              <text x={lastX} y={height - 6} textAnchor="end" fill="#9E9A8E" fontSize="10" className="font-mono-tech">
                {last.bucket}
              </text>
            )}
          </svg>

          {activePt && activeIdx !== null && (
            <div
              className="pointer-events-none absolute top-2 rounded-[4px] border-2 border-[#C8FF2E] bg-[#0B0B0D]/95 px-2.5 py-1.5 text-[11px] text-[#F4F1EA] shadow-[3px_3px_0_#FF2E88]"
              style={{
                left: `${Math.min(72, Math.max(4, ((xAt(activeIdx) / width) * 100)))}%`
              }}
            >
              <div className="font-mono-tech font-bold text-[#C8FF2E]">{activePt.bucket} UTC</div>
              <div>Queries: <strong className="font-mono-tech">{activePt.total}</strong></div>
              <div>Threats: <strong className="font-mono-tech">{activePt.threats}</strong></div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
