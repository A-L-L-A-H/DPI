'use client'

import { useState } from 'react'
import Input from '@/components/ui/Input'
import Button from '@/components/ui/Button'
import { HiMagnifyingGlass } from 'react-icons/hi2'

type DomainSearchProps = {
    onSearch: (domain: string) => void
    loading?: boolean
}

const DomainSearch = ({ onSearch, loading }: DomainSearchProps) => {
    const [domain, setDomain] = useState('')

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault()
        if (domain.trim()) {
            onSearch(domain.trim())
        }
    }

    return (
        <form onSubmit={handleSubmit} className="flex gap-2">
            <Input
                placeholder="Enter Domain Name (e.g. example.com)"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                className="w-full max-w-md"
            />
            <Button 
                variant="solid" 
                type="submit" 
                loading={loading}
                icon={<HiMagnifyingGlass />}
            >
                Check
            </Button>
        </form>
    )
}

export default DomainSearch
