import { useState } from 'react';
import type { DomainAnomaly } from '@/api';
import { Button } from '@/components/ui/button';
import { Table, TableCell, TableHead, TableHeaderCell, TableRow, TableWrap } from '@/components/ui/table';

interface EntropyScatterChartProps {
  points: DomainAnomaly[];
  title: string;
}

const THREAT_COLOR = '#FF4785';
const BENIGN_COLOR = '#16AEC7';

export function EntropyScatterChart({ points, title }: EntropyScatterChartProps) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [showTable, setShowTable] = useState(false);

  if (!points || points.length === 0) {
    return (
      <div className="flex h-44 flex-col items-center justify-center rounded-[5px] border-2 border-dashed border-[#2C2F3A] bg-[#0D0E12] text-xs text-[#9E9A8E]">
        <span>No entropy anomalies in the current window.</span>
        <span className="mt-1 font-mono-tech text-[11px] text-[#78746B]">DGA and tunnelling candidates surface here.</span>
      </div>
    );
  }

  const width = 620;
  const height = 230;
  const padL = 46;
  const padR = 18;
  const padT = 16;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxEntropy = 5;
  const maxHits = Math.max(1, ...points.map((p) => p.hits));

  const xAt = (entropy: number) => padL + (Math.min(maxEntropy, Math.max(0, entropy)) / maxEntropy) * plotW;
  const yAt = (hits: number) => padT + plotH - (hits / maxHits) * plotH;

  const activePt = hoverIdx !== null && hoverIdx < points.length ? points[hoverIdx] : null;

  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-4 text-xs font-bold">
          <span className="inline-flex items-center gap-1.5 text-[#F4F1EA]">
            <span className="inline-block h-2.5 w-2.5 rounded-full" style={{ backgroundColor: THREAT_COLOR }} />
            Blocklisted ({points.filter((p) => p.threats > 0).length})
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#F4F1EA]">
            <span className="inline-block h-2.5 w-2.5 rounded-full" style={{ backgroundColor: BENIGN_COLOR }} />
            Benign label ({points.filter((p) => p.threats === 0).length})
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
                <TableHeaderCell>Domain / signal</TableHeaderCell>
                <TableHeaderCell className="text-right">Entropy</TableHeaderCell>
                <TableHeaderCell className="text-right">Hits</TableHeaderCell>
                <TableHeaderCell className="text-right">Score</TableHeaderCell>
              </TableRow>
            </TableHead>
            <tbody>
              {points.map((p) => (
                <TableRow key={p.domain}>
                  <TableCell className="font-mono-tech">
                    <div className="break-all">{p.domain}</div>
                    <div className="mt-0.5 text-[11px] text-[#9E9A8E]">{p.reason}</div>
                  </TableCell>
                  <TableCell className="text-right font-mono-tech">{p.entropy.toFixed(2)}</TableCell>
                  <TableCell className="text-right font-mono-tech">{p.hits.toLocaleString()}</TableCell>
                  <TableCell className="text-right font-mono-tech font-bold">{p.anomalyScore}</TableCell>
                </TableRow>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      ) : (
        <div className="relative">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="h-56 w-full select-none overflow-visible"
            role="img"
            aria-label={title}
            onMouseLeave={() => setHoverIdx(null)}
          >
            {[0, 0.5, 1].map((frac) => {
              const y = padT + plotH - frac * plotH;
              return (
                <g key={frac}>
                  <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="#252834" strokeDasharray={frac === 0 ? undefined : '3 3'} />
                  <text x={padL - 8} y={y + 4} textAnchor="end" fill="#9E9A8E" fontSize="10" className="font-mono-tech">
                    {Math.round(frac * maxHits)}
                  </text>
                </g>
              );
            })}
            {[0, 1, 2, 3, 4, 5].map((e) => (
              <text key={e} x={xAt(e)} y={height - 16} textAnchor="middle" fill="#9E9A8E" fontSize="10" className="font-mono-tech">
                {e}
              </text>
            ))}
            <text x={width / 2} y={height - 2} textAnchor="middle" fill="#78746B" fontSize="10">
              leftmost-label entropy (bits / char)
            </text>
            <text x={12} y={padT + plotH / 2} textAnchor="middle" fill="#78746B" fontSize="10" transform={`rotate(-90 12 ${padT + plotH / 2})`}>
              hits
            </text>

            {points.map((p, i) => {
              const isHover = hoverIdx === i;
              const color = p.threats > 0 ? THREAT_COLOR : BENIGN_COLOR;
              return (
                <g key={p.domain}>
                  <rect
                    x={xAt(p.entropy) - 14}
                    y={yAt(p.hits) - 14}
                    width={28}
                    height={28}
                    fill="transparent"
                    onMouseEnter={() => setHoverIdx(i)}
                  />
                  <circle
                    cx={xAt(p.entropy)}
                    cy={yAt(p.hits)}
                    r={isHover ? 8 : Math.min(10, 5 + p.anomalyScore / 25)}
                    fill={color}
                    fillOpacity={p.threats > 0 ? 0.9 : 0.7}
                    stroke={isHover ? '#C8FF2E' : '#111216'}
                    strokeWidth={isHover ? 2.5 : 2}
                  />
                </g>
              );
            })}
          </svg>

          {activePt && (
            <div
              className="pointer-events-none absolute top-2 rounded-[4px] border-2 border-[#C8FF2E] bg-[#0B0B0D]/95 px-2.5 py-1.5 text-[11px] text-[#F4F1EA] shadow-[3px_3px_0_#FF2E88]"
              style={{ left: `${Math.min(68, Math.max(2, (xAt(activePt.entropy) / width) * 100))}%` }}
            >
              <div className="font-mono-tech font-bold text-[#C8FF2E]">{activePt.domain}</div>
              <div>Entropy: <strong className="font-mono-tech">{activePt.entropy.toFixed(2)}</strong> · Hits: <strong className="font-mono-tech">{activePt.hits.toLocaleString()}</strong></div>
              <div>Score: <strong className="font-mono-tech">{activePt.anomalyScore}</strong> · {activePt.reason}</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
