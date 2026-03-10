'use server'

import axios from 'axios'
import type { RtbhRoute, RtbhStats, RtbhLog, AddRoutePayload, RtbhConfig } from '../_types'

const API_BASE_URL = 'https://rtbh.apps.avatar.net.id/api'
const AUTH = {
    username: 'admin',
    password: 'admin',
}

export type ActionResponse<T> = {
    status: 'success' | 'failed'
    data?: T
    message?: string
}

export const getRtbhStatsServerAction = async (): Promise<ActionResponse<RtbhStats>> => {
    try {
        const response = await axios.get<RtbhStats>(`${API_BASE_URL}/status`, { auth: AUTH })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch RTBH stats',
        }
    }
}

export const getRtbhLogsServerAction = async (): Promise<ActionResponse<RtbhLog[]>> => {
    try {
        const response = await axios.get<RtbhLog[]>(`${API_BASE_URL}/logs`, { auth: AUTH })
        return { status: 'success', data: response.data || [] }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch logs',
        }
    }
}

export const getRtbhRoutesServerAction = async (): Promise<ActionResponse<{ routes: RtbhRoute[] }>> => {
    try {
        const response = await axios.get<{ routes: RtbhRoute[] }>(`${API_BASE_URL}/routes`, { auth: AUTH })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch routes',
        }
    }
}

export const addRtbhRouteServerAction = async (payload: AddRoutePayload): Promise<ActionResponse<any>> => {
    try {
        const response = await axios.post(`${API_BASE_URL}/routes`, payload, { auth: AUTH })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to add route',
        }
    }
}

export const deleteRtbhRouteServerAction = async (prefix: string): Promise<ActionResponse<any>> => {
    try {
        const response = await axios.delete(`${API_BASE_URL}/routes`, { 
            auth: AUTH,
            params: { prefix }
        })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to delete route',
        }
    }
}

export const getRtbhConfigServerAction = async (): Promise<ActionResponse<RtbhConfig>> => {
    try {
        const response = await axios.get<RtbhConfig>(`${API_BASE_URL}/config`, { auth: AUTH })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch config',
        }
    }
}

export const updateRtbhConfigServerAction = async (payload: Partial<RtbhConfig>): Promise<ActionResponse<any>> => {
    try {
        const response = await axios.post(`${API_BASE_URL}/config`, payload, { auth: AUTH })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to update config',
        }
    }
}
