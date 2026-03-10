'use client'

import { useState } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Button from '@/components/ui/Button'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { HiRefresh, HiTrash, HiShieldCheck } from 'react-icons/hi'
import { clearRedis, reloadBlocklists, reloadDomainThreats } from './service'

const SystemMaintenancePage = () => {
    const [loadingRedis, setLoadingRedis] = useState(false)
    const [loadingBlocklist, setLoadingBlocklist] = useState(false)
    const [loadingDomains, setLoadingDomains] = useState(false)

    const handleClearRedis = async () => {
        if (!confirm('Are you sure? This will clear all realtime stats and summaries. Historic logs are preserved on disk but recent memory will be wiped.')) return
        setLoadingRedis(true)
        const res = await clearRedis()
        setLoadingRedis(false)
        if (res.status === 'success') {
            toast.push(<Notification title="Success" type="success">Redis cache cleared.</Notification>)
        } else {
            toast.push(<Notification title="Error" type="danger">{res.message}</Notification>)
        }
    }

    const handleReloadBlocklists = async () => {
        setLoadingBlocklist(true)
        const res = await reloadBlocklists()
        setLoadingBlocklist(false)
        if (res.status === 'success') {
            toast.push(<Notification title="Success" type="success">Blocklists reloaded successfully.</Notification>)
        } else {
            toast.push(<Notification title="Error" type="danger">{res.message}</Notification>)
        }
    }

    const handleReloadDomains = async () => {
        setLoadingDomains(true)
        const res = await reloadDomainThreats()
        setLoadingDomains(false)
        if (res.status === 'success') {
            toast.push(<Notification title="Success" type="success">Domain threat feeds reloaded successfully.</Notification>)
        } else {
            toast.push(<Notification title="Error" type="danger">{res.message}</Notification>)
        }
    }

    return (
        <Container>
            <h3 className="mb-6">System Maintenance</h3>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                <AdaptiveCard>
                    <div className="flex flex-col h-full justify-between">
                        <div>
                            <div className="flex items-center gap-3 mb-4 text-red-600">
                                <HiTrash className="text-2xl" />
                                <h5 className="text-red-600">Clear Cache</h5>
                            </div>
                            <p className="mb-4 text-gray-500">
                                Flush the Redis database and reset in-memory summaries. 
                                Use this if statistics seem stuck or incorrect. 
                                This does not delete configuration.
                            </p>
                        </div>
                        <Button 
                            variant="solid" 
                            color="red-600" 
                            className="w-full bg-red-600 hover:bg-red-700 text-white" 
                            onClick={handleClearRedis}
                            loading={loadingRedis}
                        >
                            Clear Redis Data
                        </Button>
                    </div>
                </AdaptiveCard>

                <AdaptiveCard>
                    <div className="flex flex-col h-full justify-between">
                        <div>
                            <div className="flex items-center gap-3 mb-4 text-indigo-600">
                                <HiShieldCheck className="text-2xl" />
                                <h5 className="text-indigo-600">Reload Blocklists</h5>
                            </div>
                            <p className="mb-4 text-gray-500">
                                Force update of IP and CIDR blocklists from configured sources.
                                This happens automatically every 6 hours, but you can trigger it manually here.
                            </p>
                        </div>
                        <Button 
                            variant="solid" 
                            onClick={handleReloadBlocklists}
                            loading={loadingBlocklist}
                        >
                            Reload Blocklists
                        </Button>
                    </div>
                </AdaptiveCard>

                <AdaptiveCard>
                    <div className="flex flex-col h-full justify-between">
                        <div>
                            <div className="flex items-center gap-3 mb-4 text-emerald-600">
                                <HiRefresh className="text-2xl" />
                                <h5 className="text-emerald-600">Reload Threat Feeds</h5>
                            </div>
                            <p className="mb-4 text-gray-500">
                                Force update of Domain Threat Feeds.
                                Downloads the latest domain lists from external sources immediately.
                            </p>
                        </div>
                        <Button 
                            variant="solid"
                            color="emerald-600"
                            className="w-full bg-emerald-600 hover:bg-emerald-700 text-white"
                            onClick={handleReloadDomains}
                            loading={loadingDomains}
                        >
                            Reload Domain Feeds
                        </Button>
                    </div>
                </AdaptiveCard>
            </div>
        </Container>
    )
}

export default SystemMaintenancePage
