'use server'

import axios from 'axios'
import { DPI_API_URL } from '../config'
import type { DpiResponse } from './index'

export type DpiClient = {
    senderIP: string
    hostname: string
    description: string | null
    location: string | null
    permit: boolean
    isAutoCreated: boolean
    totalQueries: number
    uniqueQuerySources: number
    firstSeen: string
    lastSeen: string
    topQuerySources: { srcIP: string; count: number }[]
}

export type DpiClientsResponse = {
    total: number
    clients: DpiClient[]
}

export const getDpiClients = async (): Promise<DpiResponse<DpiClientsResponse>> => {
    try {
        const response = await axios.get<DpiClientsResponse>(`${DPI_API_URL}/clients`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        console.error('Error fetching DPI clients:', error)
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch DPI clients',
        }
    }
}
