import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const badgeVariants = cva(
  'inline-flex items-center gap-1 rounded-[4px] border px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide',
  {
    variants: {
      variant: {
        default: 'border-[#333746] bg-[#181A22] text-[#E6E2D8]',
        lime: 'border-[#0B0B0D] bg-[#C8FF2E] text-[#0B0B0D]',
        magenta: 'border-[#0B0B0D] bg-[#FF2E88] text-white',
        cyan: 'border-[#16AEC7] bg-[#0F2A31] text-[#8CEBFF]',
        violet: 'border-[#9B72F2] bg-[#211A36] text-[#DFD1FF]',
        danger: 'border-[#FF4785] bg-[#301320] text-[#FFC0D6]',
        ok: 'border-[#64A620] bg-[#16270B] text-[#B8EE7C]'
      }
    },
    defaultVariants: {
      variant: 'default'
    }
  }
);

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
