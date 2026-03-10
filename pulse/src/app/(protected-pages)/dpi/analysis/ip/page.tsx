'use client'

import { useState } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Loading from '@/components/shared/Loading'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import IpSearch from './_components/IpSearch'
import IpIntelCard from './_components/IpIntelCard'
import IpAnalyzeView from './_components/IpAnalyzeView'
import { checkIp, analyzeIp, type CheckIpResponse, type AnalyzeIpResponse } from '../../_services/analysis'

const DpiIpAnalysisPage = () => {
    const [loading, setLoading] = useState(false)
    const [checkData, setCheckData] = useState<CheckIpResponse | null>(null)
    const [analyzeData, setAnalyzeData] = useState<AnalyzeIpResponse | null>(null)

    const handleSearch = async (ip: string) => {
        setLoading(true)
        setCheckData(null)
        setAnalyzeData(null)

        try {
            // 1. Check IP Intelligence
            const checkRes = await checkIp(ip)
            if (checkRes.status === 'success' && checkRes.data) {
                setCheckData(checkRes.data)

                // 2. If we have internal data, fetch analysis
                if (checkRes.data.found && checkRes.data.checks.hasAnalyzeData) {
                    const analyzeRes = await analyzeIp(ip)
                    if (analyzeRes.status === 'success' && analyzeRes.data) {
                        setAnalyzeData(analyzeRes.data)
                    }
                }
            } else {
                toast.push(
                    <Notification title="Error" type="danger">
                        {checkRes.message || 'Failed to check IP'}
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
                        <h3>IP Analysis</h3>
                    </div>
                    
                    <div className="bg-gray-50 dark:bg-gray-800 p-4 rounded-lg">
                        <IpSearch onSearch={handleSearch} loading={loading} />
                    </div>

                    <Loading loading={loading}>
                        {checkData && (
                            <div className="animate-fade-in">
                                <IpIntelCard data={checkData} />
                                
                                {analyzeData ? (
                                    <IpAnalyzeView data={analyzeData} />
                                ) : (
                                    checkData.found && !analyzeData && (
                                        <div className="text-center py-8 text-gray-500">
                                            Client found but no analysis data available.
                                        </div>
                                    )
                                )}
                            </div>
                        )}
                    </Loading>
                </div>
            </AdaptiveCard>
        </Container>
    )
}

export default DpiIpAnalysisPage
