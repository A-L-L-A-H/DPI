'use server'

import axios from 'axios'
import type { 
    DashboardStats, 
    TrafficStats, 
    AttackEvent, 
    TopTalker, 
    PipelineDiagnostics,
    MikroTikConfig 
} from '../_types'

const API_BASE_URL = 'https://flow.apps.avatar.net.id'

export type ActionResponse<T> = {
    status: 'success' | 'failed'
    data?: T
    message?: string
}

const handleRequest = async <T>(request: Promise<any>): Promise<ActionResponse<T>> => {
    try {
        const response = await request
        return { status: 'success', data: response.data }
    } catch (error: any) {
        console.error('Netflow API Error:', error.message)
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'API Request Failed',
        }
    }
}

export const getNetflowStats = async (limit = 100) => {
    return handleRequest<DashboardStats>(axios.get(`${API_BASE_URL}/stats?limit=${limit}`))
}

export const getTopSources = async (limit = 10) => {
    return handleRequest<TopTalker[]>(axios.get(`${API_BASE_URL}/top/sources?limit=${limit}`))
}

export const getTopDestinations = async (limit = 10) => {
    return handleRequest<TopTalker[]>(axios.get(`${API_BASE_URL}/top/destinations?limit=${limit}`))
}

export const getTopPorts = async (limit = 10) => {
    return handleRequest<TopTalker[]>(axios.get(`${API_BASE_URL}/top/ports?limit=${limit}`))
}

export const getActiveAttacks = async () => {
    return handleRequest<AttackEvent[]>(axios.get(`${API_BASE_URL}/attacks`))
}

export const getRecentFlows = async (limit = 100) => {
    return handleRequest<{ flows: any[], returned: number }>(axios.get(`${API_BASE_URL}/flows?limit=${limit}`))
}

export const getPipelineDiagnostics = async () => {
    return handleRequest<PipelineDiagnostics>(axios.get(`${API_BASE_URL}/diagnostics/pipeline`))
}

export const configureMikroTik = async (config: MikroTikConfig) => {
    return handleRequest(axios.post(`${API_BASE_URL}/mitigation/mikrotik`, config))
}

export const getBlockScript = async (ip: string) => {
    return handleRequest<{ script: string, type: string }>(axios.get(`${API_BASE_URL}/mitigation/script/${ip}`))
}

export const getBatchBlockScript = async () => {
    return handleRequest<{ script: string, count: number, type: string }>(axios.get(`${API_BASE_URL}/mitigation/script/batch`))
}

export const blockIpAction = async (ip: string) => {
    return handleRequest(axios.post(`${API_BASE_URL}/block`, { ip }))
}

export const analyzeIpAction = async (ip: string) => {
    return handleRequest<{ 
        success: boolean, 
        data: { 
            client: TrafficStats & { risk_score: number }, 
            analysis: { risk_level: string, attack_count: number } 
        } 
    }>(axios.get(`${API_BASE_URL}/analyze/${ip}`))
}
