'use client'

import { useState } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Loading from '@/components/shared/Loading'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import DomainSearch from './_components/DomainSearch'
import DomainIntelCard from './_components/DomainIntelCard'
import { checkDomain, type CheckDomainResponse } from '../../_services/analysis'

const DpiDomainAnalysisPage = () => {
    const [loading, setLoading] = useState(false)
    const [checkData, setCheckData] = useState<CheckDomainResponse | null>(null)

    const handleSearch = async (domain: string) => {
        setLoading(true)
        setCheckData(null)

        try {
            const response = await checkDomain(domain)
            if (response.status === 'success' && response.data) {
                setCheckData(response.data)
            } else {
                toast.push(
                    <Notification title="Error" type="danger">
                        {response.message || 'Failed to check domain'}
                    </Notification>
                )
            }
        } catch (error) {
            toast.push(
                <Notification title="Error" type="danger">
                    An unexpected error occurred
                </Notification>
            )
        } finally {
            setLoading(false)
        }
    }

    return (
        <Container>
            <AdaptiveCard>
                <div className="flex flex-col gap-6">
                    <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2">
                        <h3>Domain Analysis</h3>
                    </div>
                    
                    <div className="bg-gray-50 dark:bg-gray-800 p-4 rounded-lg">
                        <DomainSearch onSearch={handleSearch} loading={loading} />
                    </div>

                    <Loading loading={loading}>
                        {checkData && (
                            <div className="animate-fade-in">
                                <DomainIntelCard data={checkData} />
                            </div>
                        )}
                    </Loading>
                </div>
            </AdaptiveCard>
        </Container>
    )
}

export default DpiDomainAnalysisPage
