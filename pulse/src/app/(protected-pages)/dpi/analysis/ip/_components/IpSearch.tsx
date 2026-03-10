'use client'

import { useState } from 'react'
import Input from '@/components/ui/Input'
import Button from '@/components/ui/Button'
import { HiMagnifyingGlass } from 'react-icons/hi2'

type IpSearchProps = {
    onSearch: (ip: string) => void
    loading?: boolean
}

const IpSearch = ({ onSearch, loading }: IpSearchProps) => {
    const [ip, setIp] = useState('')

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault()
        if (ip.trim()) {
            onSearch(ip.trim())
        }
    }

    return (
        <form onSubmit={handleSubmit} className="flex gap-2">
            <Input
                placeholder="Enter IP Address (e.g. 1.1.1.1 or 10.10.10.5)"
                value={ip}
                onChange={(e) => setIp(e.target.value)}
                className="w-full max-w-md"
            />
            <Button 
                variant="solid" 
                type="submit" 
                loading={loading}
                icon={<HiMagnifyingGlass />}
            >
                Search
            </Button>
        </form>
    )
}

export default IpSearch
