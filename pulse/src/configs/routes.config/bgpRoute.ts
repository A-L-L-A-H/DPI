import { ADMIN, USER } from '@/constants/roles.constant'
import type { Routes } from '@/@types/routes'

const bgpRoute: Routes = {
    '/bgp/peer': {
        key: 'bgp.peer',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
    '/bgp/rtbh': {
        key: 'bgp.rtbh',
        authority: [ADMIN, USER],
        meta: {
            pageContainerType: 'contained',
        },
    },
}

export default bgpRoute
