import * as React from 'react';
import * as SwitchPrimitive from '@radix-ui/react-switch';
import { cn } from '@/lib/utils';

export const Switch = React.forwardRef<
  React.ElementRef<typeof SwitchPrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof SwitchPrimitive.Root>
>(({ className, ...props }, ref) => (
  <SwitchPrimitive.Root
    ref={ref}
    className={cn(
      'peer inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border-2 border-[#2D303C] bg-[#0B0B0D] transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#C8FF2E] data-[state=checked]:border-[#0B0B0D] data-[state=checked]:bg-[#C8FF2E] disabled:cursor-not-allowed disabled:opacity-50',
      className
    )}
    {...props}
  >
    <SwitchPrimitive.Thumb
      className={cn(
        'pointer-events-none block h-4 w-4 translate-x-0.5 rounded-full bg-[#F4F1EA] transition-transform data-[state=checked]:translate-x-[22px] data-[state=checked]:bg-[#0B0B0D]'
      )}
    />
  </SwitchPrimitive.Root>
));
Switch.displayName = SwitchPrimitive.Root.displayName;
