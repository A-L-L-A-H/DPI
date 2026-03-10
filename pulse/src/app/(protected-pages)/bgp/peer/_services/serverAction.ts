'use server'

import axios from 'axios'
import type { BgpPeer, AddPeerPayload, UpdatePeerPayload } from '../_types'

const API_URL = 'https://rtbh.apps.avatar.net.id/api/peers'
const AUTH = {
    username: 'admin',
    password: 'admin',
}

export type ActionResponse<T> = {
    status: 'success' | 'failed'
    data?: T
    message?: string
}

export const getBgpPeersServerAction = async (): Promise<ActionResponse<BgpPeer[]>> => {
    try {
        const response = await axios.get<BgpPeer[]>(API_URL, { auth: AUTH })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch BGP peers',
        }
    }
}

export const addBgpPeerServerAction = async (payload: AddPeerPayload): Promise<ActionResponse<any>> => {
    try {
        const response = await axios.post(API_URL, payload, { auth: AUTH })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to add BGP peer',
        }
    }
}

export const updateBgpPeerServerAction = async (payload: UpdatePeerPayload): Promise<ActionResponse<any>> => {
    try {
        const response = await axios.put(API_URL, payload, { auth: AUTH })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to update BGP peer',
        }
    }
}

export const deleteBgpPeerServerAction = async (address: string): Promise<ActionResponse<any>> => {
    try {
        const response = await axios.delete(API_URL, { 
            auth: AUTH,
            params: { address }
        })
        return { status: 'success', data: response.data }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to delete BGP peer',
        }
    }
}
