export type CheckDomainResponse = {
    ok: boolean
    kind: 'domain'
    value: string
    found: boolean
    checks: {
        threatMatch: boolean
        hasUsageData: boolean
        fingerprinted: boolean
    }
    threat: {
        categories: string[]
        totalCategories: number
    }
    fingerprint: {
        app: string | null
        category: string | null
    }
    usage: {
        totalQueries: number
        uniqueSrcIPs: number
        topSrcIPs: {
            srcIP: string
            count: number
            firstSeen: string | null
            lastSeen: string | null
        }[]
    }
    checkedAt: string
}

export const checkDomain = async (domain: string): Promise<DpiResponse<CheckDomainResponse>> => {
    try {
        const response = await axios.get<CheckDomainResponse>(`${DPI_API_URL}/check`, {
            params: { kind: 'domain', value: domain }
        })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to check domain',
        }
    }
}
