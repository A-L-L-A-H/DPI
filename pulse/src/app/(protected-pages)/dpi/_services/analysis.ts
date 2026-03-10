'use server'

import axios from 'axios'
import { DPI_API_URL } from '../config'
import type { DpiResponse } from './index'

export type CheckIpResponse = {
    ok: boolean
    kind: 'ip'
    value: string
    found: boolean
    checks: {
        threatMatch: boolean
        hasAnalyzeData: boolean
        hasGeoData: boolean
    }
    threat: {
        categories: string[]
        totalCategories: number
    }
    geo: {
        country: string | null
        countryCode: string | null
        city: string | null
        asn: number | null
        asnOrg: string | null
    }
    analyze?: any
}

export type AnalyzeIpResponse = {
    ip: string
    totalQueries: number
    firstSeen: string
    lastSeen: string
    senders: string[]
    topDomains: {
        domain: string
        count: number
        percent: number
        category: string | null
    }[]
    topDstIPs: {
        dstIP: string
        count: number
        percent: number
        country: string | null
    }[]
    threatOverview: {
        totalEvents: number
        threatenedQueries: number
        threatRate: number
    }
}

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

export const checkIp = async (ip: string): Promise<DpiResponse<CheckIpResponse>> => {
    try {
        const response = await axios.get<CheckIpResponse>(`${DPI_API_URL}/check`, {
            params: { kind: 'ip', value: ip, fallback: true }
        })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to check IP',
        }
    }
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

export const analyzeIp = async (ip: string): Promise<DpiResponse<AnalyzeIpResponse>> => {
    try {
        const response = await axios.get<AnalyzeIpResponse>(`${DPI_API_URL}/analyze/${ip}`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to analyze IP',
        }
    }
}
