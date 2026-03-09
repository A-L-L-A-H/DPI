import {
    NAV_ITEM_TYPE_TITLE,
    NAV_ITEM_TYPE_COLLAPSE,
    NAV_ITEM_TYPE_ITEM,
} from '@/constants/navigation.constant'
import { ADMIN, USER } from '@/constants/roles.constant'
import type { NavigationTree } from '@/@types/navigation'

const bgpNavigationConfig: NavigationTree[] = [
    {
        key: 'network',
        path: '',
        title: 'Network',
        translateKey: 'nav.network',
        icon: 'bgp',
        type: NAV_ITEM_TYPE_TITLE,
        authority: [ADMIN, USER],
        subMenu: [
            {
                key: 'bgp',
                path: '',
                title: 'BGP',
                translateKey: 'nav.bgp.bgp',
                icon: 'bgp',
                type: NAV_ITEM_TYPE_COLLAPSE,
                authority: [ADMIN, USER],
                subMenu: [
                    {
                        key: 'bgp.peer',
                        path: '/bgp/peer',
                        title: 'Peer',
                        translateKey: 'nav.bgp.peer',
                        icon: 'bgpPeer',
                        type: NAV_ITEM_TYPE_ITEM,
                        authority: [ADMIN, USER],
                        subMenu: [],
                    },
                    {
                        key: 'bgp.rtbh',
                        path: '/bgp/rtbh',
                        title: 'RTBH',
                        translateKey: 'nav.bgp.rtbh',
                        icon: 'bgpRtbh',
                        type: NAV_ITEM_TYPE_ITEM,
                        authority: [ADMIN, USER],
                        subMenu: [],
                    },
                ],
            },
        ],
    },
]

export default bgpNavigationConfig
