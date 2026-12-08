import { Slot } from '@radix-ui/react-slot'
import type { ButtonHTMLAttributes } from 'react'

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger'
  size?: 'default' | 'compact' | 'icon'
  asChild?: boolean
}

export function Button({
  className = '', variant = 'primary', size = 'default', asChild, type = 'button', ...props
}: ButtonProps) {
  const Component = asChild ? Slot : 'button'
  return <Component className={`button button-${variant} button-${size} ${className}`}
    type={asChild ? undefined : type} {...props} />
}
