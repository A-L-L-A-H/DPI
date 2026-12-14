import * as React from 'react';
import * as TabsPrimitive from '@radix-ui/react-tabs';
import { cn } from '@/lib/utils';

export const Tabs = TabsPrimitive.Root;

export const TabsList = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.List>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.List>
>(({ className, ...props }, ref) => (
  <TabsPrimitive.List
    ref={ref}
    className={cn(
      'mb-4 inline-flex flex-wrap items-center gap-2 rounded-[6px] border-2 border-[#2C2F3A] bg-[#111216] p-1.5 shadow-[4px_4px_0_#1A1C24]',
      className
    )}
    {...props}
  />
));
TabsList.displayName = TabsPrimitive.List.displayName;

export const TabsTrigger = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.Trigger>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger>
>(({ className, ...props }, ref) => (
  <TabsPrimitive.Trigger
    ref={ref}
    className={cn(
      'inline-flex items-center gap-2 rounded-[4px] border-2 border-transparent px-3.5 py-2 text-xs font-extrabold uppercase tracking-wider text-[#9E9A8E] transition-all cursor-pointer hover:text-[#F4F1EA] data-[state=active]:border-[#0B0B0D] data-[state=active]:bg-[#C8FF2E] data-[state=active]:text-[#0B0B0D] data-[state=active]:shadow-[3px_3px_0_#FF2E88] focus-visible:outline-2 focus-visible:outline-[#C8FF2E]',
      className
    )}
    {...props}
  />
));
TabsTrigger.displayName = TabsPrimitive.Trigger.displayName;

export const TabsContent = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.Content>
>(({ className, ...props }, ref) => (
  <TabsPrimitive.Content ref={ref} className={cn('focus-visible:outline-none', className)} {...props} />
));
TabsContent.displayName = TabsPrimitive.Content.displayName;
