import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Table, TableCell, TableHead, TableHeaderCell, TableRow, TableWrap } from '@/components/ui/table';

export interface RankedBarItem {
  label: string;
  value: number;
  secondary?: number;
  subtitle?: string;
}

interface RankedBarChartProps {
  items: RankedBarItem[];
  emptyMessage?: string;
  valueSuffix?: string;
  onSelectItem?: (label: string) => void;
  activeLabel?: string;
}

const SERIES_COLORS = ['#64A620', '#16AEC7', '#FF4785', '#9B72F2'] as const;

export function RankedBarChart({
  items,
  emptyMessage = 'No data available yet.',
  valueSuffix = '',
  onSelectItem,
  activeLabel
}: RankedBarChartProps) {
  const [hovered, setHovered] = useState<RankedBarItem | null>(null);
  const [tableMode, setTableMode] = useState(false);

  if (!items || items.length === 0) {
    return (
      <div className="flex h-36 items-center justify-center rounded-[5px] border-2 border-dashed border-[#2C2F3A] bg-[#0D0E12] px-4 text-center text-xs text-[#9E9A8E]">
        {emptyMessage}
      </div>
    );
  }

  const max = Math.max(1, ...items.map((x) => x.value));
  const total = items.reduce((sum, x) => sum + x.value, 0) || 1;

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2 text-[11px] text-[#9E9A8E]">
        <span>
          {hovered
            ? `${hovered.label}: ${hovered.value.toLocaleString()}${valueSuffix} (${((hovered.value / total) * 100).toFixed(1)}%)`
            : `${items.length} bucket(s) · total ${total.toLocaleString()}${valueSuffix}`}
        </span>
        <Button type="button" size="sm" variant="outline" onClick={() => setTableMode((v) => !v)}>
          {tableMode ? 'Bars' : 'Table'}
        </Button>
      </div>

      {tableMode ? (
        <TableWrap className="max-h-56 overflow-y-auto">
          <Table>
            <TableHead>
              <TableRow>
                <TableHeaderCell>Key</TableHeaderCell>
                <TableHeaderCell className="text-right">Count</TableHeaderCell>
                <TableHeaderCell className="text-right">Share</TableHeaderCell>
              </TableRow>
            </TableHead>
            <tbody>
              {items.map((item) => (
                <TableRow
                  key={item.label}
                  className={onSelectItem ? 'cursor-pointer' : undefined}
                  onClick={() => onSelectItem?.(item.label)}
                >
                  <TableCell className="font-mono-tech">{item.label}</TableCell>
                  <TableCell className="text-right font-mono-tech font-bold">
                    {item.value.toLocaleString()}{valueSuffix}
                  </TableCell>
                  <TableCell className="text-right font-mono-tech">
                    {((item.value / total) * 100).toFixed(1)}%
                  </TableCell>
                </TableRow>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      ) : (
        <div className="space-y-2">
          {items.slice(0, 8).map((item, idx) => {
            const pct = Math.max(2, (item.value / max) * 100);
            const color = SERIES_COLORS[Math.min(idx, SERIES_COLORS.length - 1)];
            const isSelected = activeLabel && activeLabel === item.label;
            return (
              <button
                key={item.label}
                type="button"
                onClick={() => onSelectItem?.(item.label)}
                onMouseEnter={() => setHovered(item)}
                onMouseLeave={() => setHovered(null)}
                className={`group w-full rounded-[5px] border px-2.5 py-1.5 text-left transition-colors ${
                  isSelected
                    ? 'border-[#C8FF2E] bg-[#1B1E14]'
                    : 'border-transparent bg-[#15171F] hover:border-[#323644]'
                } ${onSelectItem ? 'cursor-pointer' : 'cursor-default'}`}
              >
                <div className="mb-1 flex items-center justify-between gap-2 text-xs">
                  <span className="flex min-w-0 items-center gap-2 font-mono-tech text-[#F4F1EA]">
                    <span className="inline-block h-2.5 w-2.5 shrink-0 rounded-[2px]" style={{ backgroundColor: color }} />
                    <span className="truncate">{item.label}</span>
                    {item.subtitle && <span className="truncate text-[10px] text-[#9E9A8E]">{item.subtitle}</span>}
                  </span>
                  <span className="shrink-0 font-mono-tech font-bold text-[#F4F1EA]">
                    {item.value.toLocaleString()}{valueSuffix}
                  </span>
                </div>
                <div className="h-2.5 w-full overflow-hidden rounded-r-[4px] bg-[#0B0B0D]">
                  <div
                    className="h-full rounded-r-[4px]"
                    style={{ width: `${pct}%`, backgroundColor: color }}
                  />
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
