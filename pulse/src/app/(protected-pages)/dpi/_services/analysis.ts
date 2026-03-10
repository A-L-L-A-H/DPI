'use server'

import axios from 'axios'
import { DPI_API_URL } from '../config'
import { DpiResponse } from './index'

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
        continent: string | null
        lat: number | null
        lng: number | null
        timezone: string | null
    }
    asn: {
        asn: number | null
        asnOrg: string | null
        asnCompany: string | null
        asnType: string | null
    }
    enrichment: {
        local: { mmdb: boolean }
        external: {
            attempted: boolean
            ok: boolean
            provider: string
            error: string | null
        }
    }
    analyze?: AnalyzeIpResponse
}

export type AnalyzeIpResponse = {
    ip: string
    totalQueries: number
    firstSeen: string
    lastSeen: string
    senders: string[]
    topApps: {
        app: string | null
        count: number
        percent: number
    }[]
    topCategories: {
        category: string
        count: number
        percent: number
        samples: { domain: string; count: number }[]
    }[]
    topDomains: {
        domain: string
        count: number
        percent: number
        app: string | null
        category: string | null
        country: string | null
        city: string | null
        asn: number | null
        asnOrg: string | null
        domainThreats: string[]
    }[]
    topDstIPs: {
        dstIP: string
        count: number
        percent: number
        country: string | null
        city: string | null
        asn: number | null
        asnOrg: string | null
        threats: string[]
    }[]
    topCountries: {
        country: string
        count: number
        percent: number
    }[]
    topASNs: {
        asn: number | null
        asnOrg: string | null
        count: number
        percent: number
    }[]
    topThreats: {
        category: string
        count: number
        percent: number
        examples: string[]
    }[]
    threatRiskBreakdown: any
    threatRiskBreakdownAllTime: any
    threatOverview: {
        totalEvents: number
        threatenedQueries: number
        threatRate: number
        ipVsDomainBreakdown: {
            ipEvents: number
            domainEvents: number
            ipPercent: number
            domainPercent: number
        }
        topThreatenedDomains: { domain: string; count: number }[]
        topThreatenedIPs: { dstIP: string; count: number }[]
        recentThreats: any[]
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

export type UnmappedAsn = {
    asn: number
    org: string
    count: number
}

export type UnmappedAsnsResponse = {
    totalUnmapped: number
    unmappedASNs: UnmappedAsn[]
}

export const getUnmappedAsns = async (): Promise<DpiResponse<UnmappedAsnsResponse>> => {
    try {
        const response = await axios.get<UnmappedAsnsResponse>(`${DPI_API_URL}/unmapped-asns`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch unmapped ASNs',
        }
    }
}

export type CategoryDomainsResponse = {
    category: string
    senderIP: string
    totalDomains: number
    domains: {
        domain: string
        count: number
        app: string | null
    }[]
}

export const getCategoryDomains = async (category: string, senderIP?: string): Promise<DpiResponse<CategoryDomainsResponse>> => {
    try {
        const response = await axios.get<CategoryDomainsResponse>(`${DPI_API_URL}/category/${encodeURIComponent(category)}/domains`, {
            params: { senderIP }
        })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to fetch category domains',
        }
    }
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
