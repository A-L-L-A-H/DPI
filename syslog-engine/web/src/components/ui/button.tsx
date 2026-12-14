import * as React from 'react';
import { Slot } from '@radix-ui/react-slot';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-[5px] text-xs font-extrabold uppercase tracking-wider transition-transform focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#C8FF2E] disabled:pointer-events-none disabled:opacity-50 cursor-pointer active:translate-x-[2px] active:translate-y-[2px]',
  {
    variants: {
      variant: {
        default: 'border-2 border-[#0B0B0D] bg-[#C8FF2E] text-[#0B0B0D] shadow-[3px_3px_0_#FF2E88] hover:bg-[#D5FF5E]',
        chaos: 'border-2 border-[#0B0B0D] bg-[#FF2E88] text-white shadow-[3px_3px_0_#C8FF2E] hover:bg-[#FF4A98]',
        destructive: 'border-2 border-[#FF2E88] bg-[#2B121C] text-[#FFD3E2] shadow-[3px_3px_0_#FF2E88] hover:bg-[#3F1727]',
        outline: 'border-2 border-[#323644] bg-[#16181F] text-[#F4F1EA] shadow-[3px_3px_0_#242733] hover:border-[#C8FF2E] hover:text-[#C8FF2E]',
        ghost: 'border border-transparent text-[#B8B3A6] hover:bg-[#1E2028] hover:text-[#F4F1EA]'
      },
      size: {
        default: 'h-9 px-3.5 py-2',
        sm: 'h-7 px-2.5 text-[11px]',
        lg: 'h-10 px-5 text-sm',
        icon: 'h-8 w-8'
      }
    },
    defaultVariants: {
      variant: 'outline',
      size: 'default'
    }
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, ...props }, ref) => {
    const Comp = asChild ? Slot : 'button';
    return <Comp ref={ref} className={cn(buttonVariants({ variant, size, className }))} {...props} />;
  }
);
Button.displayName = 'Button';
