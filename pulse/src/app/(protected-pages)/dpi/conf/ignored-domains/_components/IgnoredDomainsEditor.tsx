'use client'

import { useState, useEffect } from 'react'
import Input from '@/components/ui/Input'
import Button from '@/components/ui/Button'
import Tag from '@/components/ui/Tag'
import { HiPlus, HiXMark } from 'react-icons/hi2'
import { getIgnoredDomains, updateIgnoredDomains } from '../../../_services/config'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import Loading from '@/components/shared/Loading'

const IgnoredDomainsEditor = () => {
    const [domains, setDomains] = useState<string[]>([])
    const [inputValue, setInputValue] = useState('')
    const [loading, setLoading] = useState(true)
    const [saving, setSaving] = useState(false)

    useEffect(() => {
        const fetchData = async () => {
            setLoading(true)
            const response = await getIgnoredDomains()
            if (response.status === 'success' && response.data) {
                setDomains(response.data.ignoredDomains || [])
            } else {
                toast.push(
                    <Notification title="Error" type="danger">
                        {response.message || 'Failed to fetch ignored domains'}
                    </Notification>
                )
            }
            setLoading(false)
        }
        fetchData()
    }, [])

    const handleAdd = async () => {
        if (!inputValue.trim()) return
        
        const newDomain = inputValue.trim().toLowerCase()
        if (domains.includes(newDomain)) {
            toast.push(
                <Notification title="Warning" type="warning">
                    Domain already exists in the list
                </Notification>
            )
            return
        }

        const newDomains = [...domains, newDomain]
        setSaving(true)
        const response = await updateIgnoredDomains(newDomains)
        if (response.status === 'success') {
            setDomains(newDomains)
            setInputValue('')
            toast.push(
                <Notification title="Success" type="success">
                    Domain added
                </Notification>
            )
        } else {
            toast.push(
                <Notification title="Error" type="danger">
                    {response.message || 'Failed to add domain'}
                </Notification>
            )
        }
        setSaving(false)
    }

    const handleRemove = async (domainToRemove: string) => {
        const newDomains = domains.filter(d => d !== domainToRemove)
        setSaving(true)
        const response = await updateIgnoredDomains(newDomains)
        if (response.status === 'success') {
            setDomains(newDomains)
            toast.push(
                <Notification title="Success" type="success">
                    Domain removed
                </Notification>
            )
        } else {
            toast.push(
                <Notification title="Error" type="danger">
                    {response.message || 'Failed to remove domain'}
                </Notification>
            )
        }
        setSaving(false)
    }

    const handleKeyDown = (e: React.KeyboardEvent) => {
        if (e.key === 'Enter') {
            e.preventDefault()
            handleAdd()
        }
    }

    return (
        <Loading loading={loading}>
            <div className="flex gap-2 mb-6">
                <Input
                    placeholder="Enter domain to ignore (e.g. internal.local)"
                    value={inputValue}
                    onChange={(e) => setInputValue(e.target.value)}
                    onKeyDown={handleKeyDown}
                    disabled={saving}
                />
                <Button 
                    variant="solid" 
                    icon={<HiPlus />}
                    onClick={handleAdd}
                    loading={saving}
                    disabled={!inputValue.trim()}
                >
                    Add
                </Button>
            </div>

            <div className="flex flex-wrap gap-2">
                {domains.length > 0 ? (
                    domains.map((domain) => (
                        <Tag 
                            key={domain} 
                            className="bg-gray-100 text-gray-700 text-base py-1 px-3 flex items-center gap-2"
                        >
                            {domain}
                            <button 
                                className="hover:text-red-600 focus:outline-none"
                                onClick={() => handleRemove(domain)}
                                disabled={saving}
                            >
                                <HiXMark />
                            </button>
                        </Tag>
                    ))
                ) : (
                    <div className="text-gray-500 italic w-full text-center py-8">
                        No ignored domains configured. All traffic will be processed.
                    </div>
                )}
            </div>
        </Loading>
    )
}

export default IgnoredDomainsEditor
